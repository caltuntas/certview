#include <string.h>
#include <stdlib.h>
#include "x509.h"

asn1_type_definition_t *x509_general_names_definition();
asn1_type_definition_t *x509_general_name_definition();
asn1_type_definition_t* create_field()
{
  asn1_type_definition_t *f=calloc(1,sizeof(asn1_type_definition_t));
  return f;
}

asn1_type_definition_t *x509_name_definition()
{
  //Name
  asn1_type_definition_t *name =create_field();
  name->name = "Name";
  name->value_type = ASN1_SEQUENCE_OF;
  name->context.required = true;

  //RelativeDistinguishedName
  asn1_type_definition_t *rdn =create_field();
  rdn->name = "RelativeDistinguishedName";
  rdn->value_type = ASN1_SET_OF;
  rdn->context.required = true;

  add_field(name, rdn);

  //AttributeTypeAndValue
  asn1_type_definition_t *atv =create_field();
  atv->name = "AttributeTypeAndValue";
  atv->value_type = ASN1_SEQUENCE;
  atv->context.required = true;

  asn1_type_definition_t *atv_type =create_field();
  atv_type->name = "type";
  atv_type->value_type = ASN1_OBJECT_IDENTIFIER;
  atv_type->context.required = true;

  asn1_type_definition_t *atv_value =create_field();
  atv_value->name = "value";
  atv_value->value_type = ASN1_ANY;
  atv_value->context.required = true;

  add_field(atv, atv_type);
  add_field(atv, atv_value);
  add_field(rdn, atv);

  return name;
}

/*
Certificate ::= SEQUENCE {
  tbsCertificate       TBSCertificate,
  signatureAlgorithm   AlgorithmIdentifier,
  signatureValue       BIT STRING
}

TBSCertificate ::= SEQUENCE {
  version         [0]  EXPLICIT INTEGER DEFAULT 0,
  serialNumber         INTEGER,
  signature            AlgorithmIdentifier,
  issuer               Name,
  validity             Validity,
  subject              Name,
  subjectPublicKeyInfo SubjectPublicKeyInfo
  extensions      [3]  EXPLICIT Extensions OPTIONAL
}

AlgorithmIdentifier ::= SEQUENCE {
  algorithm   OBJECT IDENTIFIER,
  parameters  ANY OPTIONAL
}

Name ::= SEQUENCE OF RelativeDistinguishedName

RelativeDistinguishedName ::= SET OF AttributeTypeAndValue

AttributeTypeAndValue ::= SEQUENCE {
  type   OBJECT IDENTIFIER,
  value  ANY
}

Validity ::= SEQUENCE {
  notBefore  Time,
  notAfter   Time
}

Time ::= CHOICE {
  utcTime      UTCTime,
  generalTime  GeneralizedTime
}

SubjectPublicKeyInfo ::= SEQUENCE {
  algorithm         AlgorithmIdentifier,
  subjectPublicKey  BIT STRING
}

Extensions ::= SEQUENCE OF Extension

Extension ::= SEQUENCE {
  extnID     OBJECT IDENTIFIER,
  critical   BOOLEAN OPTIONAL,
  extnValue  OCTET STRING
}
*/
asn1_type_definition_t* create_x509_definition()
{
  asn1_type_definition_t *algorithm_identifier =create_field();
  algorithm_identifier->name = "AlgorithmIdentifier";
  algorithm_identifier->value_type = ASN1_SEQUENCE;
  algorithm_identifier->context.required = true;

  asn1_type_definition_t *ai_algorithm =create_field();
  ai_algorithm->name = "algorithm";
  ai_algorithm->value_type = ASN1_OBJECT_IDENTIFIER;
  ai_algorithm->context.required = true;

  /*
   * if algorithm is EC parameter details can be found in https://www.ietf.org/rfc/rfc5480.txt
   * 2.1.1.  Unrestricted Algorithm Identifier and Parameters
  ECParameters ::= CHOICE {
       namedCurve         OBJECT IDENTIFIER
       -- implicitCurve   NULL
       -- specifiedCurve  SpecifiedEder_print_hexmain
  }
  */
  asn1_type_definition_t *ai_parameters =create_field();
  ai_parameters->name = "parameters";
  ai_parameters->value_type = ASN1_ANY;
  ai_parameters->context.required = false;

  add_field(algorithm_identifier, ai_algorithm);
  add_field(algorithm_identifier, ai_parameters);

  asn1_type_definition_t *name =x509_name_definition();

  //Time
  asn1_type_definition_t *time =create_field();
  time->name = "Time";
  time->value_type = ASN1_CHOICE;
  time->context.required = true;

  asn1_type_definition_t *utc_time =create_field();
  utc_time->name = "utcTime";
  utc_time->value_type = ASN1_UTCTime;
  utc_time->context.required = true;

  asn1_type_definition_t *gen_time =create_field();
  gen_time->name = "generalTime";
  gen_time->value_type = ASN1_GeneralizedTime;
  gen_time->context.required = true;

  add_field(time, utc_time);
  add_field(time, gen_time);

  //Validity
  asn1_type_definition_t *validity =create_field();
  validity->name = "Validity";
  validity->value_type = ASN1_SEQUENCE;
  validity->context.required = true;

  asn1_type_definition_t *not_before =create_field();
  not_before->name = "notBefore";
  not_before->value_type = ASN1_REFERENCE_TYPE;
  not_before->context.required = true;

  asn1_type_definition_t *not_after =create_field();
  not_after->name = "notAfter";
  not_after->value_type = ASN1_REFERENCE_TYPE;
  not_after->context.required = true;

  add_field(validity, not_before);
  add_field(validity, not_after);

  not_before->reference= time;
  //add_field(not_before, time);
  //add_field(not_after, time);
  not_after->reference= time;

  //SubjectPublicKeyInfo
  asn1_type_definition_t *spki =create_field();
  spki->name = "SubjectPublicKeyInfo";
  spki->value_type = ASN1_SEQUENCE;
  spki->context.required = true;

  asn1_type_definition_t *spki_alg =create_field();
  spki_alg->name = "algorithm";
  spki_alg->value_type = ASN1_REFERENCE_TYPE;
  spki_alg->context.required = true;

  asn1_type_definition_t *spki_key =create_field();
  spki_key->name = "subjectPublicKey";
  spki_key->value_type = ASN1_BIT_STRING;
  spki_key->context.required = true;

  add_field(spki, spki_alg);
  add_field(spki, spki_key);

  //add_field(spki_alg, algorithm_identifier);
  spki_alg->reference= algorithm_identifier;

  //TBSCertificate
  asn1_type_definition_t *tbs =create_field();
  tbs->name = "TBSCertificate";
  tbs->value_type = ASN1_SEQUENCE;
  tbs->context.required = true;

  asn1_type_definition_t *tbs_version =create_field();
  tbs_version->name = "version";
  tbs_version->context.tag_number = 0;
  tbs_version->context.tagging_method = EXPLICIT;
  tbs_version->value_type = ASN1_INTEGER;
  tbs_version->context.required = false;
  tbs_version->context.has_default = true;

  asn1_type_definition_t *tbs_serial =create_field();
  tbs_serial->name = "serialNumber";
  tbs_serial->value_type = ASN1_INTEGER;
  tbs_serial->context.required = true;

  asn1_type_definition_t *tbs_sig =create_field();
  tbs_sig->name = "signature";
  tbs_sig->value_type = ASN1_REFERENCE_TYPE;
  tbs_sig->context.required = true;

  asn1_type_definition_t *tbs_issuer =create_field();
  tbs_issuer->name = "issuer";
  tbs_issuer->value_type = ASN1_REFERENCE_TYPE;
  tbs_issuer->context.required = true;

  asn1_type_definition_t *tbs_validity =create_field();
  tbs_validity->name = "validity";
  tbs_validity->value_type = ASN1_REFERENCE_TYPE;
  tbs_validity->context.required = true;

  asn1_type_definition_t *tbs_subject =create_field();
  tbs_subject->name = "subject";
  tbs_subject->value_type = ASN1_REFERENCE_TYPE;
  tbs_subject->context.required = true;

  asn1_type_definition_t *tbs_spki =create_field();
  tbs_spki->name = "subjectPublicKeyInfo";
  tbs_spki->value_type = ASN1_REFERENCE_TYPE;
  tbs_spki->context.required = true;


  asn1_type_definition_t *extension =create_field();
  extension->name = "Extension";
  extension->value_type = ASN1_SEQUENCE;
  extension->context.required = true;

  asn1_type_definition_t *extnID =create_field();
  extnID->name = "extnID";
  extnID->value_type = ASN1_OBJECT_IDENTIFIER;
  extnID->context.required = true;

  asn1_type_definition_t *critical =create_field();
  critical->name = "critical";
  critical->value_type = ASN1_BOOLEAN;
  critical->context.required = false;
  critical->context.has_default = true;   // DEFAULT FALSE

  asn1_type_definition_t *extnValue =create_field();
  extnValue->name = "extnValue";
  extnValue->value_type = ASN1_OCTET_STRING;
  extnValue->context.required = true;

  add_field(extension, extnID);
  add_field(extension, critical);
  add_field(extension, extnValue);


  asn1_type_definition_t *extensions_seq =create_field();
  extensions_seq->name = "Extensions";
  extensions_seq->value_type = ASN1_SEQUENCE_OF;
  extensions_seq->context.required = true;

  add_field(extensions_seq, extension);

  asn1_type_definition_t *tbs_extensions =create_field();
  tbs_extensions->name = "extensions";
  tbs_extensions->context.tag_number = 3;
  tbs_extensions->context.tagging_method = EXPLICIT;
  tbs_extensions->value_type = ASN1_REFERENCE_TYPE;
  tbs_extensions->context.required = false;

  //add_field(tbs_extensions, extensions_seq);
  tbs_extensions->reference= extensions_seq;

  add_field(tbs, tbs_version);
  add_field(tbs, tbs_serial);
  add_field(tbs, tbs_sig);
  add_field(tbs, tbs_issuer);
  add_field(tbs, tbs_validity);
  add_field(tbs, tbs_subject);
  add_field(tbs, tbs_spki);
  add_field(tbs, tbs_extensions);

  //add_field(tbs_sig, algorithm_identifier);
  tbs_sig->reference= algorithm_identifier;
  //add_field(tbs_issuer, name);
  tbs_issuer->reference= name;
  //add_field(tbs_validity, validity);
  tbs_validity->reference= validity;
  //add_field(tbs_subject, name);
  tbs_subject->reference= name;
  //add_field(tbs_spki, spki);
  tbs_spki->reference= spki;

  //Certificate
  asn1_type_definition_t *certificate =create_field();
  certificate->name = "Certificate";
  certificate->value_type = ASN1_SEQUENCE;
  certificate->context.required = true;

  asn1_type_definition_t *cert_tbs =create_field();
  cert_tbs->name = "tbsCertificate";
  cert_tbs->value_type = ASN1_REFERENCE_TYPE;
  cert_tbs->context.required = true;

  asn1_type_definition_t *cert_alg =create_field();
  cert_alg->name = "signatureAlgorithm";
  cert_alg->value_type = ASN1_REFERENCE_TYPE;
  cert_alg->context.required = true;

  asn1_type_definition_t *cert_sig =create_field();
  cert_sig->name = "signatureValue";
  cert_sig->value_type = ASN1_BIT_STRING;
  cert_sig->context.required = true;

  add_field(certificate, cert_tbs);
  add_field(certificate, cert_alg);
  add_field(certificate, cert_sig);

  //add_field(cert_tbs, tbs);
  cert_tbs->reference= tbs;
  //add_field(cert_alg, algorithm_identifier);
  cert_alg->reference= algorithm_identifier;
  return certificate;
}

/*
https://www.ietf.org/rfc/rfc3279.txt
ECDSA-Sig-Value ::= SEQUENCE {
    r     INTEGER,
    s     INTEGER 
}
*/
asn1_type_definition_t *x509_ecdsa_sig_value()
{
  asn1_type_definition_t *field_ecdsa =calloc(1,sizeof(asn1_type_definition_t));
  field_ecdsa->name = "ECDSA-Sig-Value";
  field_ecdsa->value_type = ASN1_SEQUENCE;
  field_ecdsa->context.required = true;

  asn1_type_definition_t *field_r=calloc(1,sizeof(asn1_type_definition_t));
  field_r->name = "r";
  field_r->value_type = ASN1_INTEGER;
  field_r->context.required = true;

  asn1_type_definition_t *field_s=calloc(1,sizeof(asn1_type_definition_t));
  field_s->name = "s";
  field_s->value_type = ASN1_INTEGER;
  field_s->context.required = true;

  add_field(field_ecdsa,field_r);
  add_field(field_ecdsa,field_s);

  return field_ecdsa;
}

algorithm_identifier_t *x509_create_algorithm_identifier_from_asn1(asn1_value_t *root)
{
  algorithm_identifier_t *alg=malloc(sizeof(*alg));
  alg->algorithm_id=root->children[0]->value.oid;
  return alg;
}


/*
id-ce-extKeyUsage OBJECT IDENTIFIER ::= { id-ce 37 }
ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId

KeyPurposeId ::= OBJECT IDENTIFIER
 */
asn1_type_definition_t *x509_extensions_extended_key_usage_definition()
{
  asn1_type_definition_t *key_usage =create_field();
  key_usage->name = "ExtKeyUsageSyntax";
  key_usage->value_type = ASN1_SEQUENCE_OF;
  key_usage->context.required = true;

  asn1_type_definition_t *purpose =create_field();
  purpose->name = "KeyPurposeId";
  purpose->value_type = ASN1_OBJECT_IDENTIFIER;
  purpose->context.required = true;

  add_field(key_usage, purpose);
  return key_usage;
}

/*
id-ce-subjectAltName OBJECT IDENTIFIER ::= { id-ce 17 }

SubjectAltName ::= GeneralNames

GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName

GeneralName ::= CHOICE {
    otherName                       [0]  AnotherName,
    rfc822Name                      [1]  IA5String,
    dNSName                         [2]  IA5String,
    x400Address                     [3]  ORAddress,
    directoryName                   [4]  Name,
    ediPartyName                    [5]  EDIPartyName,
    uniformResourceIdentifier       [6]  IA5String,
    iPAddress                       [7]  OCTET STRING,
    registeredID                    [8]  OBJECT IDENTIFIER
}
*/

//https://www.rfc-editor.org/info/rfc5280/#section-4.2.2.1
/*
AuthorityInfoAccessSyntax  ::=
          SEQUENCE SIZE (1..MAX) OF AccessDescription

  AccessDescription  ::=  SEQUENCE {
          accessMethod          OBJECT IDENTIFIER,
          accessLocation        GeneralName  }
*/
asn1_type_definition_t *x509_extensions_authority_info_access()
{
  asn1_type_definition_t *auth_info_access_syntax =create_field();
  auth_info_access_syntax->name = "AuthorityInfoAccessSyntax";
  auth_info_access_syntax->value_type = ASN1_SEQUENCE_OF;
  auth_info_access_syntax->context.required = true;

  asn1_type_definition_t *access_description =create_field();
  access_description->name = "AccessDescription";
  access_description->value_type = ASN1_SEQUENCE;
  access_description->context.required = true;

  add_field(auth_info_access_syntax, access_description);

  asn1_type_definition_t *access_method =create_field();
  access_method->name = "accessMethod";
  access_method->value_type = ASN1_OBJECT_IDENTIFIER;
  access_method->context.required = true;

  asn1_type_definition_t *access_location = create_field();
  access_location->name = "accessLocation";
  access_location->value_type = ASN1_REFERENCE_TYPE;
  access_location->context.required = true;

  asn1_type_definition_t *general_names=x509_general_name_definition();

  //add_field(access_location, general_names);
  access_location->reference= general_names;
  add_field(access_description, access_method);
  add_field(access_description, access_location);


  return auth_info_access_syntax;
}

/*
id-ce-keyUsage OBJECT IDENTIFIER ::= { id-ce 15 }
KeyUsage ::= BIT STRING {
    digitalSignature        (0),
    nonRepudiation          (1),
    keyEncipherment         (2),
    dataEncipherment        (3),
    keyAgreement            (4),
    keyCertSign             (5),
    cRLSign                 (6),
    encipherOnly            (7),
    decipherOnly            (8)
}
*/
asn1_type_definition_t *x509_extensions_key_usage_definition()
{
  asn1_type_definition_t *key_usage =create_field();
  key_usage->name = "KeyUsage";
  key_usage->value_type = ASN1_BIT_STRING;
  key_usage->context.required = true;
  return key_usage;
}

/*
-- OID: 2.5.29.19
BasicConstraints ::= SEQUENCE {
     cA                      BOOLEAN DEFAULT FALSE,
     pathLenConstraint       INTEGER (0..MAX) OPTIONAL
}
*/
asn1_type_definition_t *x509_extensions_basic_constraints_definition()
{
  asn1_type_definition_t *field_basic_constraints =create_field();
  field_basic_constraints->name = "BasicConstraints";
  field_basic_constraints->value_type = ASN1_SEQUENCE;
  field_basic_constraints->context.required = true;

  asn1_type_definition_t *field_ca =create_field();
  field_ca->name = "cA";
  field_ca->value_type = ASN1_BOOLEAN;
  field_ca->context.has_default = true;

  asn1_type_definition_t *field_path_len =create_field();
  field_path_len->name = "pathLenConstraint";
  field_path_len->value_type = ASN1_INTEGER;
  field_path_len->context.required = false;

  add_field(field_basic_constraints, field_ca);
  add_field(field_basic_constraints, field_path_len);

  return field_basic_constraints;
}

/*
AnotherName ::= SEQUENCE {
     type-id    OBJECT IDENTIFIER,
     value      [0] EXPLICIT ANY DEFINED BY type-id
}
EDIPartyName ::= SEQUENCE {
     nameAssigner            [0] DirectoryString OPTIONAL,
     partyName               [1] DirectoryString
}
GeneralName ::= CHOICE {
     otherName                       [0]     AnotherName,
     rfc822Name                      [1]     IA5String,
     dNSName                         [2]     IA5String,
     x400Address                     [3]     ORAddress,
     directoryName                   [4]     Name,
     ediPartyName                    [5]     EDIPartyName,
     uniformResourceIdentifier       [6]     IA5String,
     iPAddress                       [7]     OCTET STRING,
     registeredID                    [8]     OBJECT IDENTIFIER
}
*/
asn1_type_definition_t *x509_general_name_definition()
{
  asn1_type_definition_t *another_name = create_field();
  another_name->name = "AnotherName";
  another_name->value_type = ASN1_SEQUENCE;
  another_name->context.required = true;

  asn1_type_definition_t *an_type_id = create_field();
  an_type_id->name = "type-id";
  an_type_id->value_type = ASN1_OBJECT_IDENTIFIER;
  an_type_id->context.required = true;

  asn1_type_definition_t *an_value = create_field();
  an_value->name = "value";
  an_value->context.tag_number = 0;
  an_value->context.tagging_method = EXPLICIT;
  an_value->value_type = ASN1_ANY;
  an_value->context.required = true;

  add_field(another_name, an_type_id);
  add_field(another_name, an_value);

  asn1_type_definition_t *gn_edi = create_field();
  gn_edi->name = "ediPartyName";
  gn_edi->context.tag_number = 5;
  gn_edi->value_type = ASN1_REFERENCE_TYPE;
  gn_edi->context.tagging_method = IMPLICIT;
  gn_edi->context.required = true;

  asn1_type_definition_t *edi_name_assigner = create_field();
  edi_name_assigner->name = "nameAssigner";
  edi_name_assigner->context.tag_number = 0;
  edi_name_assigner->value_type = ASN1_ANY;   // DirectoryString
  edi_name_assigner->context.required = false;

  asn1_type_definition_t *edi_party = create_field();
  edi_party->name = "partyName";
  edi_party->context.tag_number = 1;
  edi_party->value_type = ASN1_ANY;   // DirectoryString
  edi_party->context.required = true;


  asn1_type_definition_t *edi_party_name = create_field();
  edi_party_name->name = "EDIPartyName";
  edi_party_name->value_type = ASN1_SEQUENCE;
  edi_party_name->context.required = true;
  //add_field(gn_edi, edi_party_name);
  gn_edi->reference= edi_party_name;

  add_field(edi_party_name, edi_name_assigner);
  add_field(edi_party_name, edi_party);

  asn1_type_definition_t *general_name= create_field();
  general_name->name = "GeneralName";
  general_name->value_type = ASN1_CHOICE;
  general_name->context.required = true;

  asn1_type_definition_t *gn_other = create_field();
  gn_other->name = "otherName";
  gn_other->context.tag_number = 0;
  gn_other->context.tagging_method = IMPLICIT;
  gn_other->value_type = ASN1_REFERENCE_TYPE;
  gn_other->context.required = true;

  //add_field(gn_other, another_name);
  gn_other->reference= another_name;

  asn1_type_definition_t *gn_rfc822 = create_field();
  gn_rfc822->name = "rfc822Name";
  gn_rfc822->context.tag_number = 1;
  gn_rfc822->context.tagging_method = IMPLICIT;
  gn_rfc822->value_type = ASN1_IA5String;
  gn_rfc822->context.required = true;

  asn1_type_definition_t *gn_dns = create_field();
  gn_dns->name = "dNSName";
  gn_dns->context.tag_number = 2;
  gn_dns->context.tagging_method = IMPLICIT;
  gn_dns->value_type = ASN1_IA5String;
  gn_dns->context.required = true;

  asn1_type_definition_t *gn_x400 = create_field();
  gn_x400->name = "x400Address";
  gn_x400->context.tag_number = 3;
  gn_x400->context.tagging_method = IMPLICIT;
  gn_x400->value_type = ASN1_ANY;   // ORAddress
  gn_x400->context.required = true;

  asn1_type_definition_t *gn_dir = create_field();
  gn_dir->name = "directoryName";
  gn_dir->context.tag_number = 4;
  gn_dir->value_type = ASN1_REFERENCE_TYPE;
  gn_dir->context.tagging_method = IMPLICIT;
  gn_dir->context.required = true;

  asn1_type_definition_t *name =x509_name_definition();

  //add_field(gn_dir,name);
  gn_dir->reference=name;



  asn1_type_definition_t *gn_uri = create_field();
  gn_uri->name = "uniformResourceIdentifier";
  gn_uri->context.tag_number = 6;
  gn_uri->context.tagging_method = IMPLICIT;
  gn_uri->value_type = ASN1_IA5String;
  gn_uri->context.required = true;

  asn1_type_definition_t *gn_ip = create_field();
  gn_ip->name = "iPAddress";
  gn_ip->context.tag_number = 7;
  gn_ip->context.tagging_method = IMPLICIT;
  gn_ip->value_type = ASN1_OCTET_STRING;
  gn_ip->context.required = true;

  asn1_type_definition_t *gn_regid = create_field();
  gn_regid->name = "registeredID";
  gn_regid->context.tag_number = 8;
  gn_regid->context.tagging_method = IMPLICIT;
  gn_regid->value_type = ASN1_OBJECT_IDENTIFIER;
  gn_regid->context.required = true;

  add_field(general_name, gn_other);
  add_field(general_name, gn_rfc822);
  add_field(general_name, gn_dns);
  add_field(general_name, gn_x400);
  add_field(general_name, gn_dir);
  add_field(general_name, gn_edi);
  add_field(general_name, gn_uri);
  add_field(general_name, gn_ip);
  add_field(general_name, gn_regid);

  return general_name;
}


/*
AnotherName ::= SEQUENCE {
     type-id    OBJECT IDENTIFIER,
     value      [0] EXPLICIT ANY DEFINED BY type-id
}
EDIPartyName ::= SEQUENCE {
     nameAssigner            [0] DirectoryString OPTIONAL,
     partyName               [1] DirectoryString
}
GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName

GeneralName ::= CHOICE {
     otherName                       [0]     AnotherName,
     rfc822Name                      [1]     IA5String,
     dNSName                         [2]     IA5String,
     x400Address                     [3]     ORAddress,
     directoryName                   [4]     Name,
     ediPartyName                    [5]     EDIPartyName,
     uniformResourceIdentifier       [6]     IA5String,
     iPAddress                       [7]     OCTET STRING,
     registeredID                    [8]     OBJECT IDENTIFIER
}
*/
asn1_type_definition_t *x509_general_names_definition()
{
  asn1_type_definition_t *general_names = create_field();
  general_names->name = "GeneralNames";
  general_names->value_type = ASN1_SEQUENCE_OF;
  general_names->context.required = true;

  asn1_type_definition_t *general_name=x509_general_name_definition();
  add_field(general_names, general_name);

  return general_names;
}

/*
id-ce-subjectAltName OBJECT IDENTIFIER ::= { id-ce 17 }

SubjectAltName ::= GeneralNames
 */
asn1_type_definition_t *x509_san_definition()
{
  asn1_type_definition_t *san = create_field();
  san->name = "SubjectAltName";
  san->value_type = ASN1_REFERENCE_TYPE;
  san->context.required = true;

  asn1_type_definition_t *general_names=x509_general_names_definition();

  //add_field(san, general_names);
  san->reference= general_names;

  return san;
}

/*
-- OID: 2.5.29.35
AuthorityKeyIdentifier ::= SEQUENCE {
     keyIdentifier             [0] KeyIdentifier            OPTIONAL,
     authorityCertIssuer       [1] GeneralNames             OPTIONAL,
     authorityCertSerialNumber [2] CertificateSerialNumber  OPTIONAL
}
KeyIdentifier ::= OCTET STRING
*/
asn1_type_definition_t *x509_extensions_key_identifier_definition()
{
  asn1_type_definition_t *authority_key_identifier = create_field();
  authority_key_identifier->name = "AuthorityKeyIdentifier";
  authority_key_identifier->value_type = ASN1_SEQUENCE;
  authority_key_identifier->context.required = true;

  asn1_type_definition_t *aki_keyid = create_field();
  aki_keyid->name = "keyIdentifier";
  aki_keyid->context.tag_number = 0;
  aki_keyid->context.tagging_method = IMPLICIT;
  aki_keyid->value_type = ASN1_OCTET_STRING;
  aki_keyid->context.required = false;

  asn1_type_definition_t *aki_issuer = create_field();
  aki_issuer->name = "authorityCertIssuer";
  aki_issuer->context.tag_number = 1;
  aki_issuer->context.tagging_method = IMPLICIT;
  aki_issuer->value_type = ASN1_REFERENCE_TYPE;
  aki_issuer->context.required = false;

  asn1_type_definition_t *general_names=x509_general_names_definition();
  //add_field(aki_issuer, general_names);
  aki_issuer->reference= general_names;

  asn1_type_definition_t *aki_serial = create_field();
  aki_serial->name = "authorityCertSerialNumber";
  aki_serial->context.tag_number = 2;
  aki_serial->context.tagging_method = IMPLICIT;
  aki_serial->value_type = ASN1_INTEGER;
  aki_serial->context.required = false;


  add_field(authority_key_identifier, aki_keyid);
  add_field(authority_key_identifier, aki_issuer);
  add_field(authority_key_identifier, aki_serial);

  return authority_key_identifier;
}

void decode_basic_constraints(asn1_value_t *fv)
{
  asn1_type_definition_t *field_basic_constraints=x509_extensions_basic_constraints_definition();
  asn1_type_definition_t *field_key_identifier=x509_extensions_key_identifier_definition();
  asn1_value_t *extnID=NULL;
  asn1_value_t *parent=fv->parent;
  for(int i=0; i<parent->count; i++){
    asn1_value_t *child_val=parent->children[i];
    asn1_type_definition_t *child_field=child_val->field;
    if(strcmp(child_field->name,"extnID")==0){
      oid_t *oid=child_val->value.oid;
      char *oid_str =oid_to_str(oid);
      if(strcmp(oid_str,"2.5.29.19")==0) {
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_basic_constraints,field_basic_constraints->context,root,&out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
      if(strcmp(oid_str,"2.5.29.35")==0) {
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_key_identifier,field_key_identifier->context,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_key_identifier,out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
      if(strcmp(oid_str,"2.5.29.15")==0) {
        asn1_type_definition_t *field_key_usage=x509_extensions_key_usage_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_key_usage,field_key_usage->context,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_key_usage,out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
      if(strcmp(oid_str,"2.5.29.37")==0) {
        asn1_type_definition_t *field_ext_key_usage=x509_extensions_extended_key_usage_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_ext_key_usage,field_ext_key_usage->context,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_ext_key_usage,out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
      if(strcmp(oid_str,"2.5.29.17")==0) {
        asn1_type_definition_t *field_san=x509_san_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_san,field_san->context,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_san,out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
      if(strcmp(oid_str,"1.3.6.1.5.5.7.1.1")==0) {
        asn1_type_definition_t *field_auth_info_access=x509_extensions_authority_info_access();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=bind_schema(field_auth_info_access,field_auth_info_access->context,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_auth_info_access,out);
        if(is_valid){
				  asn1_value_add_child(fv, out);
        }
      }
    }
  }
}
certificate_t *x509_create_from_asn1(asn1_value_t *root)
{
  certificate_t *cert=malloc(sizeof(*cert));
  cert->tbsCertificate=malloc(sizeof(tbs_certificate_t));
  cert->signatureValue=malloc(sizeof(signature_t));
  cert->tbsCertificate->subjectPublicKeyInfo=malloc(sizeof(subject_public_key_info_t));
  cert->tbsCertificate->subjectPublicKeyInfo->algorithm=malloc(sizeof(algorithm_identifier_t));
  cert->tbsCertificate->subjectPublicKeyInfo->subject_public_key=malloc(sizeof(subject_public_key_t));
  //TODO:hard coded extension size 
  cert->tbsCertificate->extensions=malloc(sizeof(extension_t*)*20);

  asn1_value_t *tbsCertNode=find_child_value(root,"TBSCertificate"); 
  asn1_value_t *versionNode=find_child_value(tbsCertNode,"version"); 
  asn1_value_t *spkiNode=find_child_value(tbsCertNode,"SubjectPublicKeyInfo"); 
  asn1_value_t *algorithmIdentifierNode=find_child_value(spkiNode,"AlgorithmIdentifier"); 
  asn1_value_t *algorithmNode=find_child_value(algorithmIdentifierNode,"algorithm"); 
  asn1_value_t *paramsNode=find_child_value(algorithmIdentifierNode,"parameters"); 
  asn1_value_t *subjectPubKeyNode=find_child_value(spkiNode,"subjectPublicKey"); 
  cert->tbsCertificate->subjectPublicKeyInfo->algorithm->algorithm_id=algorithmNode->value.oid;
  char *spki_alg_id =oid_to_str(cert->tbsCertificate->subjectPublicKeyInfo->algorithm->algorithm_id);
  if(strcmp(spki_alg_id,"1.2.840.10045.2.1")==0) {
    cert->tbsCertificate->subjectPublicKeyInfo->algorithm->alg_type=ALG_TYPE_EC;
    cert->tbsCertificate->subjectPublicKeyInfo->algorithm->parameters.ec_curve_id=paramsNode->value.oid;
    char *curve_id_str=oid_to_str(cert->tbsCertificate->subjectPublicKeyInfo->algorithm->parameters.ec_curve_id);
    char *b=curve_id_str;

    cert->tbsCertificate->subjectPublicKeyInfo->subject_public_key->bit_string=subjectPubKeyNode->value.bitstring;
    bit_string_t *bitstr=subjectPubKeyNode->value.bitstring;
    //https://datatracker.ietf.org/doc/html/rfc5480#section-2.2
    if(bitstr->data[1]==0x04) {
      cert->tbsCertificate->subjectPublicKeyInfo->subject_public_key->public_key.ec_point=malloc(sizeof(ecdsa_point_t));
      cert->tbsCertificate->subjectPublicKeyInfo->subject_public_key->public_key.ec_point->x=create_bigint_unsigned(bitstr->data+2,32);
      cert->tbsCertificate->subjectPublicKeyInfo->subject_public_key->public_key.ec_point->y=create_bigint_unsigned(bitstr->data+34,32);
    }
  }

  asn1_value_t *extensionsNode=find_child_value(tbsCertNode,"Extensions");
  for(int i=0; i<extensionsNode->count; i++){
    asn1_value_t *childNode=extensionsNode->children[i];
    asn1_value_t *extIdNode=find_child_value(childNode,"extnID");
    asn1_value_t *criticalNode=find_child_value(childNode,"critical");
    asn1_value_t *extValueNode=find_child_value(childNode,"extnValue");

    extension_t *extension=malloc(sizeof(*extension));
    extension->extnID=extIdNode->value.oid;
    char *str_extId =oid_to_str(extIdNode->value.oid);
    //authorityInfoAccess
    if(strcmp(str_extId,"1.3.6.1.5.5.7.1.1")==0) {
      aia_t *aia=malloc(sizeof(*aia));
      asn1_value_t *aiasyntaxNode=find_child_value(extValueNode,"AuthorityInfoAccessSyntax");
      for(int k=0; aiasyntaxNode!=NULL && k<aiasyntaxNode->count; k++){
        //asn1_value_t *accessDescNode=find_child_value(aiasyntaxNode,"AccessDescription");
        asn1_value_t *accessMethodNode=find_child_value(aiasyntaxNode->children[k],"accessMethod");
        asn1_value_t *generalNameNode=find_child_value(aiasyntaxNode->children[k],"GeneralName");
        oid_t *am_oid=accessMethodNode->value.oid;
        char *str_am_oid=oid_to_str(am_oid);
        if(strcmp(str_am_oid,"1.3.6.1.5.5.7.48.2")==0) {
          asn1_value_t *resIdNode=find_child_value(generalNameNode,"uniformResourceIdentifier");
          char *str=ia5_string_to_str(resIdNode->value.ia5string);
          aia->caIssuers=str;
        }
        else if(strcmp(str_am_oid,"1.3.6.1.5.5.7.48.1")==0) {
          asn1_value_t *resIdNode=find_child_value(generalNameNode,"uniformResourceIdentifier");
          char *str=ia5_string_to_str(resIdNode->value.ia5string);
          aia->ocsp=str;
        }
      }
      extension->value.aia=aia;
    }
    cert->tbsCertificate->extensions[i]=extension;
  }

  int version=bigint_convert_to_int(versionNode->value.bigint);
  cert->tbsCertificate->version=version;
  cert->tbsCertificate->value=tbsCertNode->tlv->start;
  cert->tbsCertificate->value_len=tbsCertNode->tlv->value_len+tbsCertNode->tlv->header_len;
  asn1_value_t *signatureAlgorithmNode=find_child_value(root,"AlgorithmIdentifier"); 
  asn1_value_t *signatureNode=find_child_value(root,"signatureValue"); 
  cert->signatureValue->bitstring=signatureNode->value.bitstring;
  cert->signatureAlgorithm=x509_create_algorithm_identifier_from_asn1(signatureAlgorithmNode);
  char *alg_id =oid_to_str(cert->signatureAlgorithm->algorithm_id);
  if(strcmp(alg_id,"1.2.840.10045.4.3.2")==0) {
    asn1_type_definition_t *field_ecdsa_sig=x509_ecdsa_sig_value();
    asn1_value_t *out=NULL;
    uint8_t *buf=signatureNode->value.bitstring->data;
		der_element_t *root = NULL;
		der_decode_status_t parse_result= der_element_decode(buf+1,signatureNode->tlv->value_len-1,&root);
    bool is_valid=bind_schema(field_ecdsa_sig,field_ecdsa_sig->context,root,&out);
    if(is_valid){
      asn1_value_t *rfv=find_child_value(out,"r"); 
      asn1_value_t *sfv=find_child_value(out,"s"); 
      decode(rfv,NULL);
      decode(sfv,NULL);
      cert->signatureValue->signature.ecdsa.r=rfv->value.bigint;
      cert->signatureValue->signature.ecdsa.s=sfv->value.bigint;
    }
  }
  return cert;
}
