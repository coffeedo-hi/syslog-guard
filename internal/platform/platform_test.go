package platform

import "testing"

func TestValidateBrowserURL(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8080",
		"http://127.0.0.1:8080/",
		"http://localhost:8080/dashboard",
		"https://syslog.example.local:8443",
	}
	for _, u := range valid {
		if err := validateBrowserURL(u); err != nil {
			t.Errorf("expected %q to be valid, got error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"javascript:alert(1)",
		"file:///C:/Windows/System32/cmd.exe",
		"cmd.exe /c calc",
		"ftp://127.0.0.1/file",
		"http://",
		"http://127.0.0.1:8080\r\nmalicious",
		"http://127.0.0.1:8080\x00",
	}
	for _, u := range invalid {
		if err := validateBrowserURL(u); err == nil {
			t.Errorf("expected %q to be rejected", u)
		}
	}
}

func TestServiceConstants(t *testing.T) {
	if ServiceName != "SyslogGuard" {
		t.Fatalf("unexpected ServiceName: %q", ServiceName)
	}
	if ServiceDisplayName == "" || ServiceDescription == "" {
		t.Fatal("service display name and description must not be empty")
	}
}
