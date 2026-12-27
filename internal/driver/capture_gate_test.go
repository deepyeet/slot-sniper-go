package driver

import (
	"context"
	"testing"
)

func TestCapturePolicyGateStructurallyBlocksSelectIdentityCodeConfirmAndPayment(t *testing.T) {
	rules := []EndpointRule{
		{Name: "terms", Method: "GET", Host: "cafe.example.invalid", PathPattern: "/terms", CaptureSafe: true},
		{Name: "calendar", Method: "GET", Host: "cafe.example.invalid", PathPattern: "/calendar", CaptureSafe: true},
		{Name: "slot_select", Method: "POST", Host: "cafe.example.invalid", PathPattern: "/slot/select", CaptureSafe: true},
		{Name: "identity", Method: "POST", Host: "cafe.example.invalid", PathPattern: "/identity", CaptureSafe: true},
		{Name: "email_code", Method: "POST", Host: "cafe.example.invalid", PathPattern: "/email-code", CaptureSafe: true},
		{Name: "confirm", Method: "POST", Host: "cafe.example.invalid", PathPattern: "/confirm", CaptureSafe: true},
		{Name: "goods_payment", Method: "GET", Host: "cafe.example.invalid", PathPattern: "/goods/pay", CaptureSafe: true, IsPayment: true},
		{Name: "unmarked", Method: "GET", Host: "cafe.example.invalid", PathPattern: "/unmarked"},
	}
	gate, err := NewCapturePolicyGate(rules, true, false)
	if err != nil {
		t.Fatalf("capture gate: %v", err)
	}
	ctx := context.Background()
	allow := []string{"https://cafe.example.invalid/terms", "https://cafe.example.invalid/calendar"}
	for _, u := range allow {
		if err := gate.CheckNetwork(ctx, ActionIntent{Kind: ActionHTTPRequest, Method: "GET", URL: u}); err != nil {
			t.Errorf("capture-safe GET %s denied: %v", u, err)
		}
	}
	deny := []struct{ method, url string }{
		{"POST", "https://cafe.example.invalid/slot/select"},
		{"POST", "https://cafe.example.invalid/identity"},
		{"POST", "https://cafe.example.invalid/email-code"},
		{"POST", "https://cafe.example.invalid/confirm"},
		{"GET", "https://cafe.example.invalid/goods/pay"},
		{"GET", "https://cafe.example.invalid/unmarked"},
		{"POST", "https://cafe.example.invalid/terms"},
	}
	for _, d := range deny {
		if err := gate.CheckNetwork(ctx, ActionIntent{Kind: ActionHTTPRequest, Method: d.method, URL: d.url}); err == nil {
			t.Errorf("capture gate allowed %s %s", d.method, d.url)
		}
	}
}
