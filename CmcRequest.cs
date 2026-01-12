using System;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace CmcModule
{
    public class CmcRequest
    {
        public static byte[] CreateSignedCmc(byte[] innerPkcs10, X509Certificate2 signingCert)
        {
            // 1. Create the Payload (PKIData with RegInfo)
            byte[] pkiData = CmcPayload.WrapPkcs10(innerPkcs10);

            // 2. Prepare the Content Info with the correct CMC OID
            // then wrap the PKIData as the content.
            // Note: We use the OID string directly to avoid lookups
            Oid cmcOid = new Oid(CmcPayload.CmcContentTypeOid);
            ContentInfo content = new ContentInfo(cmcOid, pkiData);

            // 3. Create the SignedCms envelope
            // 'false' indicates the content is embedded (Attached), not Detached.
            SignedCms cms = new SignedCms(content, false);

            // 4. Configure the Signer
            CmsSigner signer = new CmsSigner(signingCert);

            // Critical: Ensure we are using the Subject Key Identifier if required by your CA,
            // though IssuerAndSerialNumber is standard for basic requests.
            signer.SignerIdentifierType = SubjectIdentifierType.IssuerAndSerialNumber;

            // 5. Sign and Encode
            cms.ComputeSignature(signer);
            return cms.Encode();
        }
    }
}