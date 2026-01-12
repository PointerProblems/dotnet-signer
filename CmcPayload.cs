using System;
using System.Text;
using System.Formats.Asn1;
using System.Security.Cryptography;
namespace CmcModule

{
    public static class CmcPayload
    {
        // The OID for CMC: id-cct-PKIData
        public const string CmcContentTypeOid = "1.3.6.1.5.5.7.12.2";

        // OID for CMC RegInfo Control Attribute: id-cmc-regInfo
        // Microsoft maps NameValuePairs to this attribute.
        public const string CmcRegInfoOid = "1.3.6.1.5.5.7.7.18";
        public static byte[] WrapPkcs10(byte[] pkcs10Bytes)
        {
            // Use standard AsnWriter (available in .NET 5+)
            var writer = new AsnWriter(AsnEncodingRules.DER);

            // 1. PKIData ::= SEQUENCE
            using (writer.PushSequence())
            {
                // 2. controlSequence (OPTIONAL) SEQUENCE SIZE(0..MAX) OF TaggedAttribute
                using (writer.PushSequence()) 
                {
                    // TaggedAttribute ::= SEQUENCE {
                    //    bodyPartID         BodyPartID,
                    //    type               OBJECT IDENTIFIER,
                    //    values             SET OF AttributeValue
                    // }
                    using (writer.PushSequence())
                    {
                        // bodyPartID: Matches the ID in the reqSequence below (1)
                        writer.WriteInteger(1);

                        // type: id-cmc-regInfo
                        writer.WriteObjectIdentifier(CmcRegInfoOid);

                        // values: SET OF AttributeValue
                        using (writer.PushSetOf())
                        {
                            // RegInfo ::= OCTET STRING
                            // Microsoft encodes NameValuePairs as "Name=Value" strings inside this OctetString.
                            // We hardcode 'CertificateTemplate=Webserver1yr' here.
                            string templatePair = "CertificateTemplate=Webserver1yr";
                            byte[] regInfoBytes = Encoding.UTF8.GetBytes(templatePair);

                            writer.WriteOctetString(regInfoBytes);
                        }
                    }
                }

                // 3. reqSequence SEQUENCE SIZE(0..MAX) OF TaggedRequest
                using (writer.PushSequence())
                {
                    // TaggedRequest ::= CHOICE { tcr [0] IMPLICIT TaggedCertificationRequest }
                    // We use Context-Specific tag [0] (Implicit) for microsoft compatibility.
                    var tcrTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);

                    using (writer.PushSequence(tcrTag))
                    {
                        // bodyPartID INTEGER (Must match the ID in the controlSequence)
                        writer.WriteInteger(1);

                        // certificationRequest (The raw PKCS#10 bytes)
                        writer.WriteEncodedValue(pkcs10Bytes);
                    }
                }

                // cmsSequence (OPTIONAL) - Skipped
                // otherMsgSequence (OPTIONAL) - Skipped
            }

            return writer.Encode();
        }
    }
}