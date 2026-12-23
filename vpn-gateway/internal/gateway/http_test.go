package gateway

import (
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

type stubPeerManager struct{ created int; deleted string; createErr error; deleteErr error }
func(s *stubPeerManager)Create(_ context.Context,deviceID,publicKey string,expiresAt time.Time)(Provisioning,error){
 s.created++;if s.createErr != nil { return Provisioning{}, s.createErr };return Provisioning{ServerPublicKey:publicKey,Endpoint:"vpn.example.test:51820",Addresses:[]string{"10.77.0.2/32"},AllowedIPs:[]string{"0.0.0.0/0"},DNSServers:[]string{"10.77.0.1"},MTU:1380},nil
}
func(s *stubPeerManager)Delete(_ context.Context,deviceID string)error{s.deleted=deviceID;return s.deleteErr}

func TestAPIRequiresControlToken(t *testing.T){
 manager:=&stubPeerManager{};api,err:=NewAPI(manager,strings.Repeat("x",32));if err!=nil{t.Fatal(err)}
 req:=httptest.NewRequest(http.MethodPost,"/v1/peers",strings.NewReader("{}"));rec:=httptest.NewRecorder();api.Handler().ServeHTTP(rec,req)
 if rec.Code!=http.StatusUnauthorized||manager.created!=0{t.Fatalf("unauthorized request was not rejected: %d",rec.Code)}
}
func TestAPIProvisionsPeerWithoutCachingResponse(t *testing.T){
 manager:=&stubPeerManager{};token:=strings.Repeat("s",40);api,err:=NewAPI(manager,token);if err!=nil{t.Fatal(err)}
 body:=`{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","expires_at":"2030-01-01T00:00:00Z"}`
 req:=httptest.NewRequest(http.MethodPost,"/v1/peers",strings.NewReader(body));req.Header.Set("Authorization","Bearer "+token)
 rec:=httptest.NewRecorder();api.Handler().ServeHTTP(rec,req)
 if rec.Code!=http.StatusCreated||manager.created!=1{t.Fatalf("peer provisioning failed: status=%d",rec.Code)}
 if rec.Header().Get("Cache-Control")!="no-store"{t.Fatal("peer configuration must not be cached")}
 var response Provisioning;if err:=json.Unmarshal(rec.Body.Bytes(),&response);err!=nil{t.Fatal(err)}
 if response.Endpoint!="vpn.example.test:51820"||len(response.Addresses)!=1{t.Fatalf("unexpected peer config: %#v",response)}
}
func TestAPIClassifiesPeerProvisioningErrors(t *testing.T) {
	token := strings.Repeat("s", 40)
	cases := []struct {
		name string
		err error
		want int
	}{
		{name: "conflict", err: ErrPeerConflict, want: http.StatusConflict},
		{name: "invalid request", err: ErrInvalidPeerRequest, want: http.StatusBadRequest},
		{name: "gateway failure", err: errors.New("simulated gateway failure"), want: http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := &stubPeerManager{createErr: tc.err}
			api, err := NewAPI(manager, token)
			if err != nil { t.Fatal(err) }
			body := `{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","expires_at":"2030-01-01T00:00:00Z"}`
			req := httptest.NewRequest(http.MethodPost, "/v1/peers", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			api.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.want { t.Fatalf("status=%d, want %d", rec.Code, tc.want) }
		})
	}
}

func TestAPIDistinguishesMissingPeerFromGatewayFailure(t *testing.T) {
	token := strings.Repeat("s", 40)
	cases := []struct {
		name string
		err error
		want int
	}{
		{name: "missing peer", err: ErrPeerNotFound, want: http.StatusNotFound},
		{name: "invalid device id", err: ErrInvalidPeerRequest, want: http.StatusBadRequest},
		{name: "gateway failure", err: errors.New("simulated gateway failure"), want: http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := &stubPeerManager{deleteErr: tc.err}
			api, err := NewAPI(manager, token)
			if err != nil { t.Fatal(err) }
			req := httptest.NewRequest(http.MethodDelete, "/v1/peers/8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101", nil)
			req.SetPathValue("deviceID", "8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101")
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			api.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.want { t.Fatalf("status=%d, want %d", rec.Code, tc.want) }
		})
	}
}

func TestAPIRejectsTrailingJSONAndOversizedBodies(t *testing.T) {
 token := strings.Repeat("s", 40)
 cases := []struct{name, body string}{
  {"trailing JSON", `{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","expires_at":"2030-01-01T00:00:00Z"} {}`},
  {"oversized body", strings.Repeat("x", 4097)},
 }
 for _, tc := range cases {
  t.Run(tc.name, func(t *testing.T) {
   manager := &stubPeerManager{}
   api, err := NewAPI(manager, token); if err != nil { t.Fatal(err) }
   req := httptest.NewRequest(http.MethodPost, "/v1/peers", strings.NewReader(tc.body))
   req.Header.Set("Authorization", "Bearer "+token)
   rec := httptest.NewRecorder(); api.Handler().ServeHTTP(rec, req)
   if rec.Code != http.StatusBadRequest || manager.created != 0 {
    t.Fatalf("invalid request was accepted: status=%d created=%d", rec.Code, manager.created)
   }
  })
 }
}

func TestAPIRejectsMalformedBearerAuthorization(t *testing.T) {
 token := strings.Repeat("s", 40)
 manager := &stubPeerManager{}
 api, err := NewAPI(manager, token); if err != nil { t.Fatal(err) }
 for _, header := range []string{token, "Basic "+token, "Bearer"+token, "Bearer "+token+"x"} {
  req := httptest.NewRequest(http.MethodPost, "/v1/peers", strings.NewReader("{}"))
  req.Header.Set("Authorization", header)
  rec := httptest.NewRecorder(); api.Handler().ServeHTTP(rec, req)
  if rec.Code != http.StatusUnauthorized { t.Fatalf("authorization %q returned %d", header, rec.Code) }
 }
 if manager.created != 0 { t.Fatal("malformed authorization reached peer manager") }
}

func TestAPIDeletesPeer(t *testing.T){
 manager:=&stubPeerManager{};token:=strings.Repeat("s",40);api,_:=NewAPI(manager,token)
 req:=httptest.NewRequest(http.MethodDelete,"/v1/peers/8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101",nil);req.SetPathValue("deviceID","8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101");req.Header.Set("Authorization","Bearer "+token)
 rec:=httptest.NewRecorder();api.Handler().ServeHTTP(rec,req)
 if rec.Code!=http.StatusNoContent||manager.deleted==""{t.Fatalf("peer delete failed: status=%d",rec.Code)}
}
func TestAPIRejectsUnknownRequestFields(t *testing.T){
 manager:=&stubPeerManager{};token:=strings.Repeat("s",40);api,_:=NewAPI(manager,token)
 req:=httptest.NewRequest(http.MethodPost,"/v1/peers",strings.NewReader(`{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","private_key":"secret","expires_at":"2030-01-01T00:00:00Z"}`));req.Header.Set("Authorization","Bearer "+token)
 rec:=httptest.NewRecorder();api.Handler().ServeHTTP(rec,req)
 if rec.Code!=http.StatusBadRequest||manager.created!=0{t.Fatalf("unknown field accepted: status=%d",rec.Code)}
}


func TestAPIUsesSupabaseWireGuardProvisioningJSONContract(t *testing.T) {
 manager := &stubPeerManager{}
 token := strings.Repeat("s", 40)
 api, err := NewAPI(manager, token)
 if err != nil { t.Fatal(err) }
 body := `{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","expires_at":"2030-01-01T00:00:00Z"}`
 req := httptest.NewRequest(http.MethodPost, "/v1/peers", strings.NewReader(body))
 req.Header.Set("Authorization", "Bearer "+token)
 rec := httptest.NewRecorder()
 api.Handler().ServeHTTP(rec, req)
 if rec.Code != http.StatusCreated { t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String()) }

 var payload map[string]json.RawMessage
 if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil { t.Fatal(err) }
 required := []string{"server_public_key", "endpoint", "addresses", "allowed_ips", "dns_servers", "mtu"}
 for _, key := range required {
  if _, ok := payload[key]; !ok { t.Errorf("gateway response is missing Supabase contract field %q: %s", key, rec.Body.String()) }
 }
 forbidden := []string{"ServerPublicKey", "Endpoint", "Addresses", "AllowedIPs", "DNSServers", "MTU"}
 for _, key := range forbidden {
  if _, ok := payload[key]; ok { t.Errorf("gateway response contains Go field name %q instead of JSON contract names", key) }
 }
}


type dualStackPeerManager struct{}
func (dualStackPeerManager) Create(_ context.Context, _, _ string, _ time.Time) (Provisioning, error) {
 return Provisioning{
  ServerPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
  Endpoint: "vpn.example.test:51820",
  Addresses: []string{"10.77.0.2/32", "fd77:77::2/128"},
  AllowedIPs: []string{"0.0.0.0/0", "::/0"},
  DNSServers: []string{"10.77.0.1", "fd77:77::1"},
  MTU: 1380,
 }, nil
}
func (dualStackPeerManager) Delete(context.Context, string) error { return nil }

func TestAPIEmitsAndroidCompatibleDualStackVPNConfiguration(t *testing.T) {
 token := strings.Repeat("s", 40)
 api, err := NewAPI(dualStackPeerManager{}, token)
 if err != nil { t.Fatal(err) }
 body := `{"device_id":"8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","expires_at":"2030-01-01T00:00:00Z"}`
 req := httptest.NewRequest(http.MethodPost, "/v1/peers", strings.NewReader(body))
 req.Header.Set("Authorization", "Bearer "+token)
 rec := httptest.NewRecorder()
 api.Handler().ServeHTTP(rec, req)
 if rec.Code != http.StatusCreated { t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String()) }
 var got Provisioning
 if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil { t.Fatal(err) }
 if len(got.Addresses) != 2 || got.Addresses[0] != "10.77.0.2/32" || got.Addresses[1] != "fd77:77::2/128" {
  t.Fatalf("Android requires one IPv4 and one IPv6 address, got %#v", got.Addresses)
 }
 if len(got.AllowedIPs) != 2 || got.AllowedIPs[0] != "0.0.0.0/0" || got.AllowedIPs[1] != "::/0" {
  t.Fatalf("Android requires dual-stack full-tunnel routes, got %#v", got.AllowedIPs)
 }
 if len(got.DNSServers) != 2 || got.DNSServers[0] != "10.77.0.1" || got.DNSServers[1] != "fd77:77::1" {
  t.Fatalf("expected IPv4 and IPv6 tunnel DNS servers, got %#v", got.DNSServers)
 }
 if got.MTU < 1280 || got.MTU > 9000 { t.Fatalf("invalid Android MTU: %d", got.MTU) }
}
