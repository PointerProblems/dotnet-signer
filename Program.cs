// Load your existing PKCS#10 and Signing Cert
using System.Security.Cryptography.X509Certificates;

byte[] pkcs10 = File.ReadAllBytes("request.csr");
X509Certificate2 signCert = new X509Certificate2("signer.pfx", "password");

// Generate the CMC binary
byte[] cmcRequestBytes = CmcModule.CmcRequest.CreateSignedCmc(pkcs10, signCert);

// This 'cmcRequestBytes' is now binary-compatible with the output 
// of CX509CertificateRequestCMC.Encode()
File.WriteAllBytes("request.cmc", cmcRequestBytes);