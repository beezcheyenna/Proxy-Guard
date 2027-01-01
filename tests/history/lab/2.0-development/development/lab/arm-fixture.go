// Loopback service for offline ARM acceptance only. No outbound sockets.
package main

import (
 "bufio"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "encoding/pem"
 "fmt"
 "io"
 "log"
 "math/big"
 "net"
 "net/http"
 "os"
 "time"
)
var hosts = []string{"www.gstatic.com", "connectivity-check.ubuntu.com"}
var tc *tls.Config
func must(e error) { if e!=nil {panic(e)} }
func take(c net.Conn,n int) []byte {
 b:=make([]byte,n)
 _,err:=io.ReadFull(c,b)
 must(err);return b
}
func serve(c net.Conn) {
 defer c.Close()
 defer func(){if e:=recover();e!=nil{log.Printf("connection: %v",e)}}()
 must(c.SetDeadline(time.Now().Add(20*time.Second)))
 fmt.Println("OPEN",c.RemoteAddr().String());h:=take(c,2);fmt.Println("HELLO",h)
 if h[0]!=5||h[1]==0{return}
 methods:=take(c,int(h[1]))
 allowed:=false
 for _,m:= range methods { if m==0 {allowed=true} }
 if !allowed{return}
 _,e:=c.Write([]byte{5,0});must(e)
 h=take(c,5)
 if h[0]!=5||h[1]!=1||h[2]!=0||h[3]!=3{return}
 domain:=string(take(c,int(h[4])))
 p:=take(c,2)
 fmt.Println("SOCKS",domain,p);if (domain!=hosts[0]&&domain!=hosts[1])||p[0]!=1||p[1]!=187{return}
 _,e=c.Write([]byte{5,0,0,1,127,0,0,1,1,187});must(e)
 conn:=tls.Server(c,tc);defer conn.Close()
 must(conn.Handshake());fmt.Println("TLS",conn.ConnectionState().ServerName)
 if conn.ConnectionState().ServerName!=domain{return}
 r,err:=http.ReadRequest(bufio.NewReader(conn));must(err);defer r.Body.Close()
 if r.Host!=domain||r.Method!="GET"{return}
 status:="204 No Content";if _,err=os.Stat("/tmp/lab-down");err==nil {status="503 Service Unavailable"}
 _,err=fmt.Fprintf(conn,"HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",status);must(err)
 fmt.Println("SERVED",domain,status[:3])
}
func main() {
 if os.Getenv("PG_HISTORY") != "disconnected" { panic("Isolated historical fixture required") }
 if _,err:=os.Stat("/mnt/pg/ARM-ONLY");err!=nil{panic("missing test fixture")}
 k,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);must(e)
 cert:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"Only in disconnected VM"},NotBefore:time.Now().Add(-2*time.Hour),NotAfter:time.Now().Add(12*time.Hour),BasicConstraintsValid:true,IsCA:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature}
 ca,e:=x509.CreateCertificate(rand.Reader,cert,cert,&k.PublicKey,k);must(e)
 leafKey,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);must(e)
 leaf:=&x509.Certificate{SerialNumber:big.NewInt(2),Subject:pkix.Name{CommonName:hosts[0]},DNSNames:hosts,NotBefore:cert.NotBefore,NotAfter:cert.NotAfter,KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
 der,e:=x509.CreateCertificate(rand.Reader,leaf,cert,&leafKey.PublicKey,k);must(e)
 tc=&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:leafKey}},MinVersion:tls.VersionTLS12}
 s,e:=net.Listen("tcp4","127.0.0.1:1070");must(e)
 must(os.WriteFile("/tmp/lab-cert.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:ca}),0600))
 for{c,e:=s.Accept();must(e);go serve(c)}
}
