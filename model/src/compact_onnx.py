"""Build an unsigned English/Chinese experimental bundle for the Go detector."""
import argparse
import json
import shutil
from pathlib import Path

import numpy as np
from onnx.onnx_ml_pb2 import AttributeProto, ModelProto, NodeProto, TensorProto


def trim(tokenizer, words):
    model = tokenizer["model"]
    vocab = model["vocab"]
    if model["type"] != "Unigram" or model["unk_id"] != 3:
        raise ValueError("Expected the Kiji Unigram tokenizer")
    added = tokenizer["added_tokens"]
    required = {item["id"] for item in added}
    # Unigram also uses stems that are absent as standalone dictionary entries.
    prefixes = {word[:i] for word in words for i in range(3, len(word))}

    # Preserve byte fallback and single characters, including uncommon surnames.
    def keep(piece):
        word = piece.strip("▁")
        if len(piece) == 1 or piece.startswith("<0x"):
            return True
        if word.isascii():
            return len(word) <= 2 or not word.isalpha() or word.lower() in words or word.lower() in prefixes
        try:
            word.encode("gb2312")
        except UnicodeEncodeError:
            return False
        return all(c.isascii() or "\u4e00" <= c <= "\u9fff"
                   or "\u3000" <= c <= "\u303f" or "\uff01" <= c <= "\uff5e" for c in word)

    rows = [i for i, (piece, _) in enumerate(vocab) if i in required or keep(piece)]
    model["vocab"] = [vocab[i] for i in rows]
    rows.extend(sorted(i for i in required if i >= len(vocab)))
    mapping = {old: new for new, old in enumerate(rows)}
    for item in added:
        item["id"] = mapping[item["id"]]
    if rows[:260] != list(range(260)):
        raise ValueError("Byte fallback IDs changed")
    return rows


def compress(graph):
    weights = {w.name: w for w in graph.initializer}
    for node in graph.node:
        if node.op_type == "Identity" and node.input[0] in weights:
            weights[node.output[0]] = weights[node.input[0]]
    embedding = weights["model.encoder.embeddings.word_embeddings.weight"]
    nodes = []
    quantized = set()
    for node in graph.node:
        nodes.append(node)
        if node.op_type == "Gather" and node.input[0] == embedding.name:
            w = embedding
        elif (node.op_type == "MatMul" and node.input[1] in weights
              and "/encoder/layer." in node.name
              # Quantizing the final layer reduced Chinese recall.
              and "/layer.11/" not in node.name):
            w = weights[node.input[1]]
        else:
            continue
        scale_name = w.name + ".scale"
        if w.name not in quantized:
            if w.data_type != TensorProto.FLOAT or len(w.dims) != 2:
                raise ValueError(w.name)
            x = np.frombuffer(w.raw_data, dtype="<f4").reshape(w.dims)
            peak = np.abs(x).max(axis=1, keepdims=True) if w is embedding else np.abs(x).max(axis=0)
            scale = np.maximum(peak, np.float32(1e-8)) / np.float32(127)
            graph.initializer.add(name=scale_name, data_type=TensorProto.FLOAT,
                                  dims=scale.shape, raw_data=scale.tobytes())
            w.raw_data = np.rint(x / scale).astype(np.int8).tobytes()
            w.data_type = TensorProto.INT8
            quantized.add(w.name)
        if w is embedding:
            # Only dequantize selected rows.
            output = node.output[0]
            node.output[0] += ".int8"
            nodes.extend([
                NodeProto(op_type="Gather", input=[scale_name, node.input[1]], output=[output + ".scale"]),
                NodeProto(op_type="Cast", input=[node.output[0]], output=[output + ".float"],
                          attribute=[AttributeProto(name="to", type=AttributeProto.INT, i=TensorProto.FLOAT)]),
                NodeProto(op_type="Mul", input=[output + ".float", output + ".scale"], output=[output]),
            ])
        else:
            node.domain = "com.microsoft"
            node.op_type = "DynamicQuantizeMatMul"
            node.input.append(scale_name)
    if embedding.name not in quantized or len(quantized) != 67:
        raise ValueError(f"Unexpected Kiji graph: {len(quantized)} matrices")
    del graph.node[:]
    graph.node.extend(nodes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--english-words", type=Path, help="Trim using an English word list, e.g. /usr/share/dict/words")
    parser.add_argument("--trim-only", action="store_true", help="Keep original FP32 precision")
    args = parser.parse_args()
    if args.trim_only and not args.english_words:
        parser.error("--trim-only requires --english-words")
    tokenizer = json.loads((args.source / "tokenizer.json").read_text(encoding="utf8"))
    rows = None
    if args.english_words:
        words = set(args.english_words.read_text(encoding="utf8").lower().split())
        rows = trim(tokenizer, words)
    model = ModelProto.FromString((args.source / "model.onnx").read_bytes())
    if rows:
        embedding = next(w for w in model.graph.initializer
                         if w.name == "model.encoder.embeddings.word_embeddings.weight")
        if embedding.data_type != TensorProto.FLOAT or len(embedding.dims) != 2:
            raise ValueError("Expected FP32 word embeddings")
        matrix = np.frombuffer(embedding.raw_data, dtype="<f4").reshape(embedding.dims)
        embedding.raw_data = matrix[rows].tobytes()
        embedding.dims[0] = len(rows)
        del matrix
    if not args.trim_only:
        model.opset_import.add(domain="com.microsoft", version=1)
        compress(model.graph)
    args.output.mkdir()
    for name in ("label_mappings.json", "crf_transitions.json"):
        shutil.copyfile(args.source / name, args.output / name)
    (args.output / "tokenizer.json").write_text(json.dumps(tokenizer, ensure_ascii=False), encoding="utf8")
    (args.output / "model.onnx").write_bytes(model.SerializeToString())
    print("Vocabulary size:", len(tokenizer["model"]["vocab"]))


if __name__ == "__main__":
    main()
