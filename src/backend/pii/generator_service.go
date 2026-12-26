package pii

import (
	"math/rand"
	"sync"
	"time"

	piiGenerators "github.com/dataiku/kiji-proxy/src/backend/pii/generators"
)

// PII entity labels recognized by the generator service.
const (
	labelSurname          = "SURNAME"
	labelFirstName        = "FIRSTNAME"
	labelBuildingNum      = "BUILDINGNUM"
	labelDateOfBirth      = "DATEOFBIRTH"
	labelEmail            = "EMAIL"
	labelPhoneNumber      = "PHONENUMBER"
	labelCity             = "CITY"
	labelURL              = "URL"
	labelCompanyName      = "COMPANYNAME"
	labelState            = "STATE"
	labelZip              = "ZIP"
	labelStreet           = "STREET"
	labelCountry          = "COUNTRY"
	labelSSN              = "SSN"
	labelDriverLicenseNum = "DRIVERLICENSENUM"
	labelPassportID       = "PASSPORTID"
	labelNationalID       = "NATIONALID"
	labelIDCardNum        = "IDCARDNUM"
	labelTaxNum           = "TAXNUM"
	labelLicensePlateNum  = "LICENSEPLATENUM"
	labelPassword         = "PASSWORD"
	labelIBAN             = "IBAN"
	labelAge              = "AGE"
	labelSecurityToken    = "SECURITYTOKEN"
	labelCreditCardNumber = "CREDITCARDNUMBER"
	labelUsername         = "USERNAME"
)

// GeneratorService handles PII replacement generation
type GeneratorService struct {
	mu  sync.Mutex // rand.Rand is not safe for concurrent requests
	rng *rand.Rand
}

// NewGeneratorService creates a new generator service
func NewGeneratorService() *GeneratorService {
	// #nosec G404 - Using math/rand for deterministic PII generation, not security-critical
	return &GeneratorService{
		rng: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// generateAttempts is how many times a label's generator may collide with the
// original before we fall back to the deterministic placeholder.
const generateAttempts = 3

// GenerateReplacement generates a replacement for the given PII label and
// original text. The replacement is guaranteed to differ from the original:
// returning it unchanged would leak the very PII we are masking, so after a
// few collisions we fall back to GenericGenerator's [REDACTED_...] placeholder,
// which embeds a hash of the original and therefore never equals it.
func (s *GeneratorService) GenerateReplacement(label, originalText string) string {
	// Restoration replaces substrings. A bare number such as "45" would also
	// rewrite unrelated digits in responses and tool arguments.
	if label == labelAge || label == labelBuildingNum {
		return freshMappingPlaceholder()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	generator := s.getGeneratorForLabel(label)
	for attempt := 0; attempt < generateAttempts; attempt++ {
		if replacement := generator(originalText); replacement != originalText {
			return replacement
		}
	}
	return piiGenerators.GenericGenerator(label, originalText)
}

// getGeneratorForLabel returns the appropriate generator function for the given label
func (s *GeneratorService) getGeneratorForLabel(label string) func(string) string {
	generators := map[string]func(string) string{
		labelSurname:          func(original string) string { return piiGenerators.SurnameGenerator(s.rng, original) },
		labelFirstName:        func(original string) string { return piiGenerators.FirstNameGenerator(s.rng, original) },
		labelDateOfBirth:      func(original string) string { return piiGenerators.DateOfBirthGenerator(s.rng, original) },
		labelEmail:            func(original string) string { return piiGenerators.EmailGenerator(s.rng, original) },
		labelPhoneNumber:      func(original string) string { return piiGenerators.PhoneGenerator(s.rng, original) },
		labelCity:             func(original string) string { return piiGenerators.CityGenerator(s.rng, original) },
		labelURL:              func(original string) string { return piiGenerators.UrlGenerator(s.rng, original) },
		labelCompanyName:      func(original string) string { return piiGenerators.CompanyNameGenerator(s.rng, original) },
		labelState:            func(original string) string { return piiGenerators.StateGenerator(s.rng, original) },
		labelZip:              func(original string) string { return piiGenerators.ZipCodeGenerator(s.rng, original) },
		labelStreet:           func(original string) string { return piiGenerators.StreetGenerator(s.rng, original) },
		labelCountry:          func(original string) string { return piiGenerators.CountryGenerator(s.rng, original) },
		labelSSN:              func(original string) string { return piiGenerators.SSNGenerator(s.rng, original) },
		labelDriverLicenseNum: func(original string) string { return piiGenerators.DriverLicenseNumGenerator(s.rng, original) },
		labelPassportID:       func(original string) string { return piiGenerators.PassportIdGenerator(s.rng, original) },
		labelNationalID:       func(original string) string { return piiGenerators.NationalIdGenerator(s.rng, original) },
		labelIDCardNum:        func(original string) string { return piiGenerators.IDCardNumGenerator(s.rng, original) },
		labelTaxNum:           func(original string) string { return piiGenerators.TaxNumGenerator(s.rng, original) },
		labelLicensePlateNum:  func(original string) string { return piiGenerators.LicensePlateNumGenerator(s.rng, original) },
		labelPassword:         func(original string) string { return piiGenerators.PasswordGenerator(s.rng, original) },
		labelIBAN:             func(original string) string { return piiGenerators.IbanGenerator(s.rng, original) },
		labelSecurityToken:    func(original string) string { return piiGenerators.SecurityTokenGenerator(s.rng, original) },
		labelCreditCardNumber: func(original string) string { return piiGenerators.CreditCardGenerator(s.rng, original) },
		labelUsername:         func(original string) string { return piiGenerators.UsernameGenerator(s.rng, original) },
	}

	if generator, exists := generators[label]; exists {
		return generator
	}

	// Return generic generator for unknown labels
	return func(original string) string { return piiGenerators.GenericGenerator(label, original) }
}
