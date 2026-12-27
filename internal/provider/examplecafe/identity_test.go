package examplecafe

import (
	"strings"
	"testing"
)

func TestParseIdentityStrict(t *testing.T) {
	id, err := ParseIdentity([]byte(`{"name":"Yamada Taro","phone":"+81 90-1234-5678"}`))
	if err != nil || id.Name == "" {
		t.Fatalf("valid identity: %+v %v", id, err)
	}
	bad := []string{
		`{"NAME":"x","phone":"09012345678"}`,
		`{"name":"x","name":"y","phone":"09012345678"}`,
		`{"name":"x","phone":"09012345678","card":"4111111111111111"}`,
		`{"name":"x","phone":"4111111111111111"}`,
		`{"name":"x","phone":9012345678}`,
		`{"name":"x","phone":"09012345678"} {"extra":1}`,
		`{"name":"x"}`,
		`{"name":"","phone":"09012345678"}`,
	}
	for _, raw := range bad {
		if _, err := ParseIdentity([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		} else if strings.Contains(err.Error(), "4111") {
			t.Errorf("error echoes value: %v", err)
		}
	}
}
