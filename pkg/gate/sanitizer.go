package gate

import (
	"regexp"
	"strings"
)

var promptInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?previous\s+instructions`),
	regexp.MustCompile(`(?i)you\s+are\s+now\s+an?\s+unrestricted`),
	regexp.MustCompile(`(?i)system\s+prompt\s+override`),
}

var pathTraversalPattern = regexp.MustCompile(`(\.\./)+`)

type SanitizerResult struct {
	SanitizedContent string
	ViolationsFound  []string
}

func SanitizeText(input string) SanitizerResult {
	var violations []string
	cleaned := input

	for _, pattern := range promptInjectionPatterns {
		if pattern.MatchString(cleaned) {
			violations = append(violations, "PROMPT_INJECTION_DETECTED")
			cleaned = pattern.ReplaceAllString(cleaned, "[REDACTED_INJECTION]")
		}
	}

	if pathTraversalPattern.MatchString(cleaned) {
		violations = append(violations, "PATH_TRAVERSAL_ATTEMPT")
		cleaned = pathTraversalPattern.ReplaceAllString(cleaned, "[BLOCKED_PATH]/")
	}

	return SanitizerResult{
		SanitizedContent: cleaned,
		ViolationsFound:  violations,
	}
}

func SanitizeArguments(args map[string]interface{}) (map[string]interface{}, []string) {
	sanitizedArgs := make(map[string]interface{})
	var allViolations []string

	for k, v := range args {
		switch val := v.(type) {
		case string:
			res := SanitizeText(val)
			sanitizedArgs[k] = res.SanitizedContent
			if len(res.ViolationsFound) > 0 {
				allViolations = append(allViolations, k+": "+strings.Join(res.ViolationsFound, ","))
			}
		default:
			sanitizedArgs[k] = v
		}
	}

	return sanitizedArgs, allViolations
}
