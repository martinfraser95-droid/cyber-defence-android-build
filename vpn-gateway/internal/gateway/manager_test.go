package gateway

import (
 "context"
 "encoding/base64"
 "errors"
 "os"
 "net/netip"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

type fakeRunner struct { calls [][]string; fail bool; failAt int }
func(f *fakeRunner)Run(_ context.Context,name string,args ...string)([]byte,error){
 call:=append([]string{name},args...);f.calls=append(f.calls,call)
 if f.fail || (f.failAt > 0 && len(f.calls) == f.failAt) { return nil,errors.New("simulated wg failure") }
 return nil,nil
}
func testConfig(path string)Config{
 return Config{Interface:"wg0",ClientPrefix:mustPrefix("10.77.0.0/29"),ServerAddress:mustAddr("10.77.0.1"),
  ClientIPv6Prefix:mustPrefix("fd77:77::/64"),ServerIPv6Address:mustAddr("fd77:77::1"),
  ServerPublicKey:base64.StdEncoding.EncodeToString(bytesOf(7)),Endpoint:"vpn.example.test:51820",
  AllowedIPs:[]string{"0.0.0.0/0","::/0"},DNSServers:[]string{"10.77.0.1","fd77:77::1"},MTU:1380,StateFile:path}
}
func bytesOf(v byte)[]byte{b:=make([]byte,32);for i:=range b{b[i]=v};return b}
func mustPrefix(v string)netip.Prefix{p,e:=netip.ParsePrefix(v);if e!=nil{panic(e)};return p}
func mustAddr(v string)netip.Addr{a,e:=netip.ParseAddr(v);if e!=nil{panic(e)};return a}
const deviceA="8f2f3a11-6c0a-4d44-8d2b-4dce09d8b101"
const deviceB="8f2f3a11-6c0a-4d44-8d2b-4dce09d8b102"
func key(v byte)string{return base64.StdEncoding.EncodeToString(bytesOf(v))}

func TestCreateIsIdempotentAndPersistsPeer(t *testing.T){
 path:=filepath.Join(t.TempDir(),"state","peers.json");runner:=&fakeRunner{}
 manager,err:=NewManager(testConfig(path),runner);if err!=nil{t.Fatal(err)}
 first,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));if err!=nil{t.Fatal(err)}
 if len(first.Addresses)!=2||first.Addresses[0]!="10.77.0.2/32"||first.Addresses[1]!="fd77:77::2/128"{t.Fatalf("unexpected dual-stack addresses: %#v",first.Addresses)}
 if !strings.Contains(runner.calls[0][6],"fd77:77::2/128"){t.Fatalf("WireGuard peer command omitted IPv6 route: %#v",runner.calls[0])}
 second,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));if err!=nil{t.Fatal(err)}
 if first.Addresses[0]!=second.Addresses[0]||len(runner.calls)!=1{t.Fatal("same device/key should be idempotent")}
 info,err:=os.Stat(path);if err!=nil{t.Fatal(err)}
 if info.Mode().Perm()!=0600{t.Fatalf("peer state permissions = %o, want 600",info.Mode().Perm())}
 reloaded,err:=NewManager(testConfig(path),runner);if err!=nil{t.Fatal(err)}
 if err:=reloaded.Reconcile(context.Background());err!=nil{t.Fatal(err)}
 if len(runner.calls)!=2{t.Fatalf("reconcile should restore one peer, calls=%d",len(runner.calls))}
}

func TestCreateRejectsKeyConflictForSameDevice(t *testing.T){
 manager,err:=NewManager(testConfig(filepath.Join(t.TempDir(),"peers.json")),&fakeRunner{});if err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceA,key(2),time.Now().Add(24*time.Hour));!errors.Is(err,ErrPeerConflict){t.Fatalf("expected typed key conflict, got %v",err)}
}

func TestDeleteRemovesPeerAndFreesAddress(t *testing.T){
 runner:=&fakeRunner{};manager,err:=NewManager(testConfig(filepath.Join(t.TempDir(),"peers.json")),runner);if err!=nil{t.Fatal(err)}
 first,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));if err!=nil{t.Fatal(err)}
 if err:=manager.Delete(context.Background(),deviceA);err!=nil{t.Fatal(err)}
 next,err:=manager.Create(context.Background(),deviceB,key(2),time.Now().Add(24*time.Hour));if err!=nil{t.Fatal(err)}
 if first.Addresses[0]!=next.Addresses[0]||first.Addresses[1]!=next.Addresses[1]{t.Fatal("deleted dual-stack addresses should be reusable")}
}

func TestGatewayCommandFailureDoesNotPersistPeer(t *testing.T){
 runner:=&fakeRunner{fail:true};path:=filepath.Join(t.TempDir(),"peers.json")
 manager,err:=NewManager(testConfig(path),runner);if err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));err==nil{t.Fatal("expected wg command failure")}
 if _,err:=os.Stat(path);!errors.Is(err,os.ErrNotExist){t.Fatalf("peer state should not be persisted: %v",err)}
}

func TestPoolExhaustion(t *testing.T){
 cfg:=testConfig(filepath.Join(t.TempDir(),"peers.json"));cfg.ClientPrefix=mustPrefix("10.88.0.0/30");cfg.ServerAddress=mustAddr("10.88.0.1")
 manager,err:=NewManager(cfg,&fakeRunner{});if err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceB,key(2),time.Now().Add(24*time.Hour));err==nil||!strings.Contains(err.Error(),"pool is full"){t.Fatalf("expected pool exhaustion, got %v",err)}
}

func TestRejectsUnsafeAddressPools(t *testing.T) {
 cases := []struct {
  name string
  configure func(*Config)
 }{
  {"IPv4 pool broader than /16", func(cfg *Config) { cfg.ClientPrefix = mustPrefix("10.0.0.0/15"); cfg.ServerAddress = mustAddr("10.0.0.1") }},
  {"public IPv4 pool", func(cfg *Config) { cfg.ClientPrefix = mustPrefix("198.51.100.0/24"); cfg.ServerAddress = mustAddr("198.51.100.1") }},
  {"IPv4 pool with host bits set", func(cfg *Config) { cfg.ClientPrefix = mustPrefix("10.77.0.1/24"); cfg.ServerAddress = mustAddr("10.77.0.2") }},
  {"global IPv6 pool", func(cfg *Config) { cfg.ClientIPv6Prefix = mustPrefix("2001:db8:77::/64"); cfg.ServerIPv6Address = mustAddr("2001:db8:77::1") }},
  {"link-local IPv6 server", func(cfg *Config) { cfg.ServerIPv6Address = mustAddr("fe80::1") }},
  {"IPv6 pool with host bits set", func(cfg *Config) { cfg.ClientIPv6Prefix = mustPrefix("fd77:77::1/64"); cfg.ServerIPv6Address = mustAddr("fd77:77::2") }},
 }
 for _, tc := range cases {
  t.Run(tc.name, func(t *testing.T) {
   cfg := testConfig(filepath.Join(t.TempDir(), "peers.json"))
   tc.configure(&cfg)
   if _, err := NewManager(cfg, &fakeRunner{}); err == nil {
    t.Fatal("unsafe address pool should be rejected")
   }
  })
 }
}

func TestRequiresDualStackFullTunnelRoutes(t *testing.T) {
 cases := []struct {
  name string
  routes []string
 }{
  {"missing IPv4 default route", []string{"10.77.0.0/24", "::/0"}},
  {"missing IPv6 default route", []string{"0.0.0.0/0", "fd77:77::/64"}},
  {"duplicate IPv4 default route", []string{"0.0.0.0/0", "0.0.0.0/0", "::/0"}},
 }
 for _, tc := range cases {
  t.Run(tc.name, func(t *testing.T) {
   cfg := testConfig(filepath.Join(t.TempDir(), "peers.json"))
   cfg.AllowedIPs = tc.routes
   if _, err := NewManager(cfg, &fakeRunner{}); err == nil {
    t.Fatal("gateway must reject routes that are not a unique dual-stack full tunnel")
   }
  })
 }
}

func TestRejectsInvalidConfigurationAndKeys(t *testing.T){
 cfg:=testConfig(filepath.Join(t.TempDir(),"peers.json"));cfg.ServerPublicKey="not-a-key"
 if _,err:=NewManager(cfg,&fakeRunner{});err==nil{t.Fatal("expected invalid server public key rejection")}
 cfg=testConfig(filepath.Join(t.TempDir(),"peers.json"));manager,err:=NewManager(cfg,&fakeRunner{});if err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),"bad-device-id",key(1),time.Now().Add(24*time.Hour));!errors.Is(err,ErrInvalidPeerRequest){t.Fatalf("expected typed invalid device id rejection, got %v",err)}
 if _,err:=manager.Create(context.Background(),deviceA,"bad-key",time.Now().Add(24*time.Hour));!errors.Is(err,ErrInvalidPeerRequest){t.Fatalf("expected typed invalid public key rejection, got %v",err)}
}

func TestExpiredPeersAreRemovedAndAddressesReused(t *testing.T) {
 path:=filepath.Join(t.TempDir(),"peers.json")
 runner:=&fakeRunner{}
 manager,err:=NewManager(testConfig(path),runner);if err!=nil{t.Fatal(err)}
 first,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(30*time.Millisecond));if err!=nil{t.Fatal(err)}
 time.Sleep(60*time.Millisecond)
 if err:=manager.ExpirePeers(context.Background());err!=nil{t.Fatal(err)}
 data,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 if strings.TrimSpace(string(data))!="[]"{t.Fatalf("expired peer still persisted: %s",data)}
 next,err:=manager.Create(context.Background(),deviceB,key(2),time.Now().Add(24*time.Hour));if err!=nil{t.Fatal(err)}
 if first.Addresses[0]!=next.Addresses[0]||first.Addresses[1]!=next.Addresses[1]{t.Fatal("expired peer addresses were not reclaimed")}
 if len(runner.calls)!=3{t.Fatalf("expected add, expiry removal and new add; calls=%d",len(runner.calls))}
}

func TestRejectsExpiredAndOverlongPeerExpiry(t *testing.T) {
 manager,err:=NewManager(testConfig(filepath.Join(t.TempDir(),"peers.json")),&fakeRunner{});if err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(-time.Minute));err==nil{t.Fatal("expired peer expiry should be rejected")}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(91*24*time.Hour));err==nil{t.Fatal("expiry beyond device credential lifetime should be rejected")}
}

func TestConstantTimeTokenComparison(t *testing.T){
 if !ConstantTimeTokenEqual(strings.Repeat("a",32),strings.Repeat("a",32)){t.Fatal("matching token rejected")}
 if ConstantTimeTokenEqual(strings.Repeat("a",32),strings.Repeat("b",32)){t.Fatal("mismatched token accepted")}
 if ConstantTimeTokenEqual("",""){t.Fatal("empty token must be rejected")}
}

func TestExpiredPeerCleanupRollsBackWhenRemovalFails(t *testing.T) {
 path:=filepath.Join(t.TempDir(),"peers.json")
 runner:=&fakeRunner{}
 manager,err:=NewManager(testConfig(path),runner);if err!=nil{t.Fatal(err)}
 expiry:=time.Now().Add(30*time.Millisecond)
 if _,err:=manager.Create(context.Background(),deviceA,key(1),expiry);err!=nil{t.Fatal(err)}
 if _,err:=manager.Create(context.Background(),deviceB,key(2),expiry);err!=nil{t.Fatal(err)}
 time.Sleep(60*time.Millisecond)
 runner.failAt=4 // first expired peer is removed; second removal fails.
 if err:=manager.ExpirePeers(context.Background());err==nil{t.Fatal("expected simulated removal failure")}
 if len(runner.calls)!=5{t.Fatalf("expected two adds, two removal attempts and one rollback; calls=%d",len(runner.calls))}
 if !strings.Contains(strings.Join(runner.calls[4]," "),"allowed-ips"){t.Fatalf("expected rollback to restore the first peer: %#v",runner.calls[4])}
 data,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 if !strings.Contains(string(data),deviceA)||!strings.Contains(string(data),deviceB){t.Fatalf("failed expiry cleanup must preserve both saved peers: %s",data)}
 if _,err:=manager.Create(context.Background(),deviceA,key(1),time.Now().Add(24*time.Hour));err!=nil{t.Fatalf("manager lost peer after rollback: %v",err)}
}

func TestRejectsUnsafeWireGuardInterfaceNames(t *testing.T) {
	cases := []string{"", "-h", "wg/0", "wg 0", "wg0;id", "1234567890123456", "wg0\\n"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(filepath.Join(t.TempDir(), "peers.json"))
			cfg.Interface = name
			if _, err := NewManager(cfg, &fakeRunner{}); err == nil {
				t.Fatalf("unsafe WireGuard interface name %q was accepted", name)
			}
		})
	}
}

func TestAcceptsValidWireGuardInterfaceNames(t *testing.T) {
	for _, name := range []string{"wg0", "cd-vpn0", "wg_test", "wg.1", "123456789012345"} {
		if !validInterfaceName(name) {
			t.Errorf("valid Linux interface name %q was rejected", name)
		}
	}
}
