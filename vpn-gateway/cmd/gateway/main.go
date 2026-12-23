package main

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "log"
 "net"
 "net/http"
 "net/netip"
 "os"
 "os/exec"
 "os/signal"
 "strconv"
 "syscall"
 "strings"
 "time"

 "cyberdefenceai/vpn-gateway/internal/gateway"
)

type execRunner struct{}
func(execRunner)Run(ctx context.Context,name string,args ...string)([]byte,error){
 output,err:=exec.CommandContext(ctx,name,args...).CombinedOutput()
 if err!=nil{return nil,fmt.Errorf("%s failed: %w: %s",name,err,strings.TrimSpace(string(output)))}
 return output,nil
}
func required(name string)(string,error){value:=strings.TrimSpace(os.Getenv(name));if value==""{return "",fmt.Errorf("%s is required",name)};return value,nil}
func main(){if err:=run();err!=nil{log.Fatal(err)}}
func run()error{
 iface,err:=required("WG_INTERFACE");if err!=nil{return err}
 prefixText,err:=required("WG_CLIENT_CIDR");if err!=nil{return err}
 prefix,err:=netip.ParsePrefix(prefixText);if err!=nil{return err}
 serverText,err:=required("WG_SERVER_ADDRESS");if err!=nil{return err}
 serverAddress,err:=netip.ParseAddr(serverText);if err!=nil{return err}
 prefix6Text,err:=required("WG_CLIENT_IPV6_CIDR");if err!=nil{return err}
 prefix6,err:=netip.ParsePrefix(prefix6Text);if err!=nil{return err}
 server6Text,err:=required("WG_SERVER_IPV6_ADDRESS");if err!=nil{return err}
 server6,err:=netip.ParseAddr(server6Text);if err!=nil{return err}
 privateKeyFile,err:=required("WG_SERVER_PRIVATE_KEY_FILE");if err!=nil{return err}
 endpointHost,err:=required("WG_ENDPOINT_HOST");if err!=nil{return err}
 portText,err:=required("WG_ENDPOINT_PORT");if err!=nil{return err}
 port,err:=strconv.Atoi(portText);if err!=nil||port<1||port>65535{return errors.New("WG_ENDPOINT_PORT must be 1-65535")}
 controlToken,err:=required("WG_CONTROL_TOKEN");if err!=nil{return err}
 if len(controlToken)<32{return errors.New("WG_CONTROL_TOKEN must be at least 32 characters")}
 allowedText,err:=required("WG_ALLOWED_IPS");if err!=nil{return err}
 dnsText,err:=required("WG_DNS_SERVERS");if err!=nil{return err}
 stateFile,err:=required("WG_STATE_FILE");if err!=nil{return err}
 mtuText:=os.Getenv("WG_MTU");mtu:=1380
 if mtuText!=""{mtu,err=strconv.Atoi(mtuText);if err!=nil{return err}}
 if !validEndpointHost(endpointHost){return errors.New("WG_ENDPOINT_HOST must be a valid host name or IP address")}
 endpoint:=net.JoinHostPort(endpointHost,strconv.Itoa(port))
 privateKey,err:=os.ReadFile(privateKeyFile);if err!=nil{return err}
 privateKey=[]byte(strings.TrimSpace(string(privateKey)))
 if len(privateKey)==0{return errors.New("WireGuard server private key file is empty")}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"wg","pubkey");cmd.Stdin=bytes.NewReader(privateKey)
 pub,err:=cmd.Output();if err!=nil{return fmt.Errorf("could not derive WireGuard server public key: %w",err)}
 if _,err:=(execRunner{}).Run(ctx,"wg","show",iface);err!=nil{return fmt.Errorf("WireGuard interface %s is not active: %w",iface,err)}
 cfg:=gateway.Config{
  Interface:iface,ClientPrefix:prefix,ServerAddress:serverAddress,
  ClientIPv6Prefix:prefix6,ServerIPv6Address:server6,
  ServerPublicKey:strings.TrimSpace(string(pub)),Endpoint:endpoint,
  AllowedIPs:splitCSV(allowedText),DNSServers:splitCSV(dnsText),MTU:mtu,StateFile:stateFile,
 }
 manager,err:=gateway.NewManager(cfg,execRunner{});if err!=nil{return err}
 reconcileCtx,reconcileCancel:=context.WithTimeout(context.Background(),15*time.Second);defer reconcileCancel()
 if err:=manager.Reconcile(reconcileCtx);err!=nil{return fmt.Errorf("could not restore gateway peers: %w",err)}
 api,err:=gateway.NewAPI(manager,controlToken);if err!=nil{return err}
 listen:=strings.TrimSpace(os.Getenv("WG_CONTROL_LISTEN"));if listen==""{listen="127.0.0.1:8787"}
 host,_,err:=net.SplitHostPort(listen);if err!=nil{return err}
 ip:=net.ParseIP(host);if ip==nil||!ip.IsLoopback(){return errors.New("WG_CONTROL_LISTEN must bind to localhost; expose it only through an authenticated TLS reverse proxy")}
 server:=&http.Server{Addr:listen,Handler:api.Handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:15*time.Second,IdleTimeout:60*time.Second}
 runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
 defer stop()
 go func() {
  ticker := time.NewTicker(time.Minute)
  defer ticker.Stop()
  for {
   select {
   case <-runCtx.Done():
    return
   case <-ticker.C:
    sweepCtx, sweepCancel := context.WithTimeout(runCtx, 10*time.Second)
    if err := manager.ExpirePeers(sweepCtx); err != nil && !errors.Is(err, context.Canceled) {
     log.Printf("VPN peer expiry sweep failed")
    }
    sweepCancel()
   }
  }
 }()
 serveErr := make(chan error, 1)
 go func() { serveErr <- server.ListenAndServe() }()
 log.Printf("VPN gateway control API listening on %s",listen)
 select {
 case err := <-serveErr:
  if errors.Is(err, http.ErrServerClosed) { return nil }
  return err
 case <-runCtx.Done():
  shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
  defer shutdownCancel()
  if err := server.Shutdown(shutdownCtx); err != nil {
   _ = server.Close()
   return fmt.Errorf("gateway HTTP shutdown failed: %w", err)
  }
  if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
   return err
  }
  return nil
 }
}
func splitCSV(value string)[]string{parts:=strings.Split(value,",");out:=make([]string,0,len(parts));for _,part:=range parts{if trimmed:=strings.TrimSpace(part);trimmed!=""{out=append(out,trimmed)}};return out}

func validEndpointHost(host string) bool {
 if address, err := netip.ParseAddr(host); err == nil && address.IsValid() { return true }
 if len(host) == 0 || len(host) > 253 || strings.Contains(host, ":") { return false }
 labels := strings.Split(host, ".")
 if len(labels) < 2 { return false }
 for _, label := range labels {
  if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
  for _, char := range label {
   if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-') { return false }
  }
 }
 return true
}
