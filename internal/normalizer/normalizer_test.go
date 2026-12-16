package normalizer

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "Double URL Encoded SQLi",
			input:    "%2527%2520OR%25201%253D1--",
			expected: "' OR 1=1--",
		},
		{
			name:     "Broken Percent Bypass Attempt (%ZZ)",
			input:    "%ZZ%27+OR+1%3D1--",
			expected: "%ZZ' OR 1=1--",
		},
		{
			name:     "Null Byte Split Evasion",
			input:    "SEL%00ECT%20*%20FROM%20users",
			expected: "SELECT * FROM users",
		},
		{
			name:     "HTML Entity Encoded XSS",
			input:    "&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;",
			expected: "<script>alert(1)</script>",
		},
		{
			name:     "Tabs and Newlines Obfuscation",
			input:    "  UNION\t\n  SELECT   1,2  ",
			expected: "UNION SELECT 1,2",
		},
		{
			name:     "Benign Text With Literal Percent",
			input:    "Summer sale 50% off today",
			expected: "Summer sale 50% off today",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Normalize(tc.input)
			if got != tc.expected {
				t.Errorf("Normalize(%q) = %q; want %q", tc.input, got, tc.expected)
			}
		})
	}
}