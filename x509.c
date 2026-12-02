#include <string.h>
#include <stdlib.h>
#include "x509.h"

asn1_type_t *x509_general_names_definition();
asn1_type_t *x509_general_name_definition();
asn1_type_t* create_field()
{
  asn1_type_t *f=calloc(1,sizeof(asn1_type_t));
  return f;
}

asn1_type_t *x509_name_definition()
{
  //Name
  asn1_type_t *name =create_field();
  name->name = "Name";
  name->value_type = SEQUENCE;
  name->pc = CONSTRUCTED;
  name->element_type = REFERENCE_TYPE;
  name->reference_type = "RelativeDistinguishedName";
  name->required = true;

  //RelativeDistinguishedName
  asn1_type_t *rdn =create_field();
  rdn->name = "RelativeDistinguishedName";
  rdn->value_type = SET;
  rdn->pc = CONSTRUCTED;
  rdn->element_type = REFERENCE_TYPE;
  rdn->reference_type = "AttributeTypeAndValue";
  rdn->required = true;

  add_field(name, rdn);

  //AttributeTypeAndValue
  asn1_type_t *atv =create_field();
  atv->name = "AttributeTypeAndValue";
  atv->value_type = SEQUENCE;
  atv->pc = CONSTRUCTED;
  atv->required = true;

  asn1_type_t *atv_type =create_field();
  atv_type->name = "type";
  atv_type->value_type = OBJECT_IDENTIFIER;
  atv_type->required = true;

  asn1_type_t *atv_value =create_field();
  atv_value->name = "value";
  atv_value->value_type = ANY;
  atv_value->required = true;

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
asn1_type_t* create_x509_definition()
{
  asn1_type_t *algorithm_identifier =create_field();
  algorithm_identifier->name = "AlgorithmIdentifier";
  algorithm_identifier->value_type = SEQUENCE;
  algorithm_identifier->pc = CONSTRUCTED;
  algorithm_identifier->required = true;

  asn1_type_t *ai_algorithm =create_field();
  ai_algorithm->name = "algorithm";
  ai_algorithm->value_type = OBJECT_IDENTIFIER;
  ai_algorithm->required = true;

  /*
   * if algorithm is EC parameter details can be found in https://www.ietf.org/rfc/rfc5480.txt
   * 2.1.1.  Unrestricted Algorithm Identifier and Parameters
  ECParameters ::= CHOICE {
       namedCurve         OBJECT IDENTIFIER
       -- implicitCurve   NULL
       -- specifiedCurve  SpecifiedEder_print_hexmain
  }
  */
  asn1_type_t *ai_parameters =create_field();
  ai_parameters->name = "parameters";
  ai_parameters->value_type = ANY;
  ai_parameters->required = false;

  add_field(algorithm_identifier, ai_algorithm);
  add_field(algorithm_identifier, ai_parameters);

  asn1_type_t *name =x509_name_definition();

  //Time
  asn1_type_t *time =create_field();
  time->name = "Time";
  time->value_type = CHOICE;
  time->required = true;

  asn1_type_t *utc_time =create_field();
  utc_time->name = "utcTime";
  utc_time->value_type = UTCTime;
  utc_time->required = true;

  asn1_type_t *gen_time =create_field();
  gen_time->name = "generalTime";
  gen_time->value_type = GeneralizedTime;
  gen_time->required = true;

  add_field(time, utc_time);
  add_field(time, gen_time);

  //Validity
  asn1_type_t *validity =create_field();
  validity->name = "Validity";
  validity->value_type = SEQUENCE;
  validity->pc = CONSTRUCTED;
  validity->required = true;

  asn1_type_t *not_before =create_field();
  not_before->name = "notBefore";
  not_before->value_type = REFERENCE_TYPE;
  not_before->reference_type = "Time";
  not_before->required = true;

  asn1_type_t *not_after =create_field();
  not_after->name = "notAfter";
  not_after->value_type = REFERENCE_TYPE;
  not_after->reference_type = "Time";
  not_after->required = true;

  add_field(validity, not_before);
  add_field(validity, not_after);

  add_field(not_before, time);
  add_field(not_after, time);

  //SubjectPublicKeyInfo
  asn1_type_t *spki =create_field();
  spki->name = "SubjectPublicKeyInfo";
  spki->value_type = SEQUENCE;
  spki->pc = CONSTRUCTED;
  spki->required = true;

  asn1_type_t *spki_alg =create_field();
  spki_alg->name = "algorithm";
  spki_alg->value_type = REFERENCE_TYPE;
  spki_alg->reference_type = "AlgorithmIdentifier";
  spki_alg->required = true;

  asn1_type_t *spki_key =create_field();
  spki_key->name = "subjectPublicKey";
  spki_key->value_type = BIT_STRING;
  spki_key->required = true;

  add_field(spki, spki_alg);
  add_field(spki, spki_key);

  add_field(spki_alg, algorithm_identifier);

  //TBSCertificate
  asn1_type_t *tbs =create_field();
  tbs->name = "TBSCertificate";
  tbs->value_type = SEQUENCE;
  tbs->pc = CONSTRUCTED;
  tbs->required = true;

  asn1_type_t *tbs_version =create_field();
  tbs_version->name = "version";
  tbs_version->tag_class = CONTEXT_SPECIFIC;
  tbs_version->tag_number = 0;
  tbs_version->encoding_type = EXPLICIT;
  tbs_version->value_type = INTEGER;
  tbs_version->required = false;
  tbs_version->has_default = true;

  asn1_type_t *tbs_serial =create_field();
  tbs_serial->name = "serialNumber";
  tbs_serial->value_type = INTEGER;
  tbs_serial->required = true;

  asn1_type_t *tbs_sig =create_field();
  tbs_sig->name = "signature";
  tbs_sig->value_type = REFERENCE_TYPE;
  tbs_sig->reference_type = "AlgorithmIdentifier";
  tbs_sig->required = true;

  asn1_type_t *tbs_issuer =create_field();
  tbs_issuer->name = "issuer";
  tbs_issuer->value_type = REFERENCE_TYPE;
  tbs_issuer->reference_type = "Name";
  tbs_issuer->required = true;

  asn1_type_t *tbs_validity =create_field();
  tbs_validity->name = "validity";
  tbs_validity->value_type = REFERENCE_TYPE;
  tbs_validity->reference_type = "Validity";
  tbs_validity->required = true;

  asn1_type_t *tbs_subject =create_field();
  tbs_subject->name = "subject";
  tbs_subject->value_type = REFERENCE_TYPE;
  tbs_subject->reference_type = "Name";
  tbs_subject->required = true;

  asn1_type_t *tbs_spki =create_field();
  tbs_spki->name = "subjectPublicKeyInfo";
  tbs_spki->value_type = REFERENCE_TYPE;
  tbs_spki->reference_type = "SubjectPublicKeyInfo";
  tbs_spki->required = true;


  asn1_type_t *extension =create_field();
  extension->name = "Extension";
  extension->value_type = SEQUENCE;
  extension->pc = CONSTRUCTED;
  extension->required = true;

  asn1_type_t *extnID =create_field();
  extnID->name = "extnID";
  extnID->value_type = OBJECT_IDENTIFIER;
  extnID->required = true;

  asn1_type_t *critical =create_field();
  critical->name = "critical";
  critical->value_type = BOOLEAN;
  critical->required = false;
  critical->has_default = true;   // DEFAULT FALSE

  asn1_type_t *extnValue =create_field();
  extnValue->name = "extnValue";
  extnValue->value_type = OCTET_STRING;
  extnValue->required = true;

  add_field(extension, extnID);
  add_field(extension, critical);
  add_field(extension, extnValue);


  asn1_type_t *extensions_seq =create_field();
  extensions_seq->name = "Extensions";
  extensions_seq->value_type = SEQUENCE;
  extensions_seq->pc = CONSTRUCTED;
  extensions_seq->element_type = REFERENCE_TYPE;
  extensions_seq->reference_type = "Extension";
  extensions_seq->required = true;

  add_field(extensions_seq, extension);

  asn1_type_t *tbs_extensions =create_field();
  tbs_extensions->name = "extensions";
  tbs_extensions->tag_class = CONTEXT_SPECIFIC;
  tbs_extensions->tag_number = 3;
  tbs_extensions->encoding_type = EXPLICIT;
  tbs_extensions->value_type = REFERENCE_TYPE;
  tbs_extensions->reference_type = "Extensions";
  tbs_extensions->required = false;

  add_field(tbs_extensions, extensions_seq);

  add_field(tbs, tbs_version);
  add_field(tbs, tbs_serial);
  add_field(tbs, tbs_sig);
  add_field(tbs, tbs_issuer);
  add_field(tbs, tbs_validity);
  add_field(tbs, tbs_subject);
  add_field(tbs, tbs_spki);
  add_field(tbs, tbs_extensions);

  add_field(tbs_sig, algorithm_identifier);
  add_field(tbs_issuer, name);
  add_field(tbs_validity, validity);
  add_field(tbs_subject, name);
  add_field(tbs_spki, spki);

  //Certificate
  asn1_type_t *certificate =create_field();
  certificate->name = "Certificate";
  certificate->value_type = SEQUENCE;
  certificate->pc = CONSTRUCTED;
  certificate->required = true;

  asn1_type_t *cert_tbs =create_field();
  cert_tbs->name = "tbsCertificate";
  cert_tbs->value_type = REFERENCE_TYPE;
  cert_tbs->reference_type = "TBSCertificate";
  cert_tbs->required = true;

  asn1_type_t *cert_alg =create_field();
  cert_alg->name = "signatureAlgorithm";
  cert_alg->value_type = REFERENCE_TYPE;
  cert_alg->reference_type = "AlgorithmIdentifier";
  cert_alg->required = true;

  asn1_type_t *cert_sig =create_field();
  cert_sig->name = "signatureValue";
  cert_sig->value_type = BIT_STRING;
  cert_sig->required = true;

  add_field(certificate, cert_tbs);
  add_field(certificate, cert_alg);
  add_field(certificate, cert_sig);

  add_field(cert_tbs, tbs);
  add_field(cert_alg, algorithm_identifier);
  return certificate;
}

/*
https://www.ietf.org/rfc/rfc3279.txt
ECDSA-Sig-Value ::= SEQUENCE {
    r     INTEGER,
    s     INTEGER 
}
*/
asn1_type_t *x509_ecdsa_sig_value()
{
  asn1_type_t *field_ecdsa =calloc(1,sizeof(asn1_type_t));
  field_ecdsa->name = "ECDSA-Sig-Value";
  field_ecdsa->value_type = SEQUENCE;
  field_ecdsa->pc = CONSTRUCTED;
  field_ecdsa->required = true;

  asn1_type_t *field_r=calloc(1,sizeof(asn1_type_t));
  field_r->name = "r";
  field_r->value_type = INTEGER;
  field_r->required = true;

  asn1_type_t *field_s=calloc(1,sizeof(asn1_type_t));
  field_s->name = "s";
  field_s->value_type = INTEGER;
  field_s->required = true;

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
asn1_type_t *x509_extensions_extended_key_usage_definition()
{
  asn1_type_t *key_usage =create_field();
  key_usage->name = "ExtKeyUsageSyntax";
  key_usage->value_type = SEQUENCE;
  key_usage->pc = CONSTRUCTED;
  key_usage->element_type = REFERENCE_TYPE;
  key_usage->reference_type = "KeyPurposeId";
  key_usage->required = true;

  asn1_type_t *purpose =create_field();
  purpose->name = "KeyPurposeId";
  purpose->value_type = OBJECT_IDENTIFIER;
  purpose->pc = PRIMITIVE;
  purpose->required = true;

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
asn1_type_t *x509_extensions_authority_info_access()
{
  asn1_type_t *auth_info_access_syntax =create_field();
  auth_info_access_syntax->name = "AuthorityInfoAccessSyntax";
  auth_info_access_syntax->value_type = SEQUENCE;
  auth_info_access_syntax->pc = CONSTRUCTED;
  auth_info_access_syntax->element_type = REFERENCE_TYPE;
  auth_info_access_syntax->reference_type = "AccessDescription";
  auth_info_access_syntax->required = true;

  asn1_type_t *access_description =create_field();
  access_description->name = "AccessDescription";
  access_description->value_type = SEQUENCE;
  access_description->pc = CONSTRUCTED;
  access_description->required = true;

  add_field(auth_info_access_syntax, access_description);

  asn1_type_t *access_method =create_field();
  access_method->name = "accessMethod";
  access_method->value_type = OBJECT_IDENTIFIER;
  access_method->required = true;

  asn1_type_t *access_location = create_field();
  access_location->name = "accessLocation";
  access_location->value_type = REFERENCE_TYPE;
  access_location->pc = CONSTRUCTED;
  access_location->reference_type = "GeneralName";
  access_location->required = true;

  asn1_type_t *general_names=x509_general_name_definition();

  add_field(access_location, general_names);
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
asn1_type_t *x509_extensions_key_usage_definition()
{
  asn1_type_t *key_usage =create_field();
  key_usage->name = "KeyUsage";
  key_usage->value_type = BIT_STRING;
  key_usage->required = true;
  return key_usage;
}

/*
-- OID: 2.5.29.19
BasicConstraints ::= SEQUENCE {
     cA                      BOOLEAN DEFAULT FALSE,
     pathLenConstraint       INTEGER (0..MAX) OPTIONAL
}
*/
asn1_type_t *x509_extensions_basic_constraints_definition()
{
  asn1_type_t *field_basic_constraints =create_field();
  field_basic_constraints->name = "BasicConstraints";
  field_basic_constraints->value_type = SEQUENCE;
  field_basic_constraints->pc = CONSTRUCTED;
  field_basic_constraints->required = true;

  asn1_type_t *field_ca =create_field();
  field_ca->name = "cA";
  field_ca->value_type = BOOLEAN;
  field_ca->has_default = true;

  asn1_type_t *field_path_len =create_field();
  field_path_len->name = "pathLenConstraint";
  field_path_len->value_type = INTEGER;
  field_path_len->required = false;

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
asn1_type_t *x509_general_name_definition()
{
  asn1_type_t *another_name = create_field();
  another_name->name = "AnotherName";
  another_name->value_type = SEQUENCE;
  another_name->pc = CONSTRUCTED;
  another_name->required = true;

  asn1_type_t *an_type_id = create_field();
  an_type_id->name = "type-id";
  an_type_id->value_type = OBJECT_IDENTIFIER;
  an_type_id->required = true;

  asn1_type_t *an_value = create_field();
  an_value->name = "value";
  an_value->tag_class = CONTEXT_SPECIFIC;
  an_value->tag_number = 0;
  an_value->encoding_type = EXPLICIT;
  an_value->value_type = ANY;
  an_value->required = true;

  add_field(another_name, an_type_id);
  add_field(another_name, an_value);

  asn1_type_t *gn_edi = create_field();
  gn_edi->name = "ediPartyName";
  gn_edi->tag_class = CONTEXT_SPECIFIC;
  gn_edi->tag_number = 5;
  gn_edi->value_type = REFERENCE_TYPE;
  gn_edi->encoding_type = IMPLICIT;
  gn_edi->reference_type = "EDIPartyName";
  gn_edi->pc = CONSTRUCTED;
  gn_edi->required = true;

  asn1_type_t *edi_name_assigner = create_field();
  edi_name_assigner->name = "nameAssigner";
  edi_name_assigner->tag_class = CONTEXT_SPECIFIC;
  edi_name_assigner->tag_number = 0;
  edi_name_assigner->value_type = ANY;   // DirectoryString
  edi_name_assigner->required = false;

  asn1_type_t *edi_party = create_field();
  edi_party->name = "partyName";
  edi_party->tag_class = CONTEXT_SPECIFIC;
  edi_party->tag_number = 1;
  edi_party->value_type = ANY;   // DirectoryString
  edi_party->required = true;


  asn1_type_t *edi_party_name = create_field();
  edi_party_name->name = "EDIPartyName";
  edi_party_name->value_type = SEQUENCE;
  edi_party_name->pc = CONSTRUCTED;
  edi_party_name->required = true;
  add_field(gn_edi, edi_party_name);

  add_field(edi_party_name, edi_name_assigner);
  add_field(edi_party_name, edi_party);

  asn1_type_t *general_name= create_field();
  general_name->name = "GeneralName";
  general_name->value_type = CHOICE;
  general_name->required = true;

  asn1_type_t *gn_other = create_field();
  gn_other->name = "otherName";
  gn_other->tag_class = CONTEXT_SPECIFIC;
  gn_other->tag_number = 0;
  gn_other->encoding_type = IMPLICIT;
  gn_other->value_type = REFERENCE_TYPE;
  gn_other->reference_type = "AnotherName";
  gn_other->required = true;

  add_field(gn_other, another_name);

  asn1_type_t *gn_rfc822 = create_field();
  gn_rfc822->name = "rfc822Name";
  gn_rfc822->tag_class = CONTEXT_SPECIFIC;
  gn_rfc822->tag_number = 1;
  gn_rfc822->encoding_type = IMPLICIT;
  gn_rfc822->value_type = IA5String;
  gn_rfc822->required = true;

  asn1_type_t *gn_dns = create_field();
  gn_dns->name = "dNSName";
  gn_dns->tag_class = CONTEXT_SPECIFIC;
  gn_dns->tag_number = 2;
  gn_dns->encoding_type = IMPLICIT;
  gn_dns->value_type = IA5String;
  gn_dns->required = true;

  asn1_type_t *gn_x400 = create_field();
  gn_x400->name = "x400Address";
  gn_x400->tag_class = CONTEXT_SPECIFIC;
  gn_x400->tag_number = 3;
  gn_x400->encoding_type = IMPLICIT;
  gn_x400->value_type = ANY;   // ORAddress
  gn_x400->required = true;

  asn1_type_t *gn_dir = create_field();
  gn_dir->name = "directoryName";
  gn_dir->tag_class = CONTEXT_SPECIFIC;
  gn_dir->tag_number = 4;
  gn_dir->value_type = REFERENCE_TYPE;
  gn_dir->encoding_type = IMPLICIT;
  gn_dir->reference_type = "Name";
  gn_dir->pc = CONSTRUCTED;
  gn_dir->required = true;

  asn1_type_t *name =x509_name_definition();

  add_field(gn_dir,name);



  asn1_type_t *gn_uri = create_field();
  gn_uri->name = "uniformResourceIdentifier";
  gn_uri->tag_class = CONTEXT_SPECIFIC;
  gn_uri->tag_number = 6;
  gn_uri->encoding_type = IMPLICIT;
  gn_uri->value_type = IA5String;
  gn_uri->required = true;

  asn1_type_t *gn_ip = create_field();
  gn_ip->name = "iPAddress";
  gn_ip->tag_class = CONTEXT_SPECIFIC;
  gn_ip->tag_number = 7;
  gn_ip->encoding_type = IMPLICIT;
  gn_ip->value_type = OCTET_STRING;
  gn_ip->required = true;

  asn1_type_t *gn_regid = create_field();
  gn_regid->name = "registeredID";
  gn_regid->tag_class = CONTEXT_SPECIFIC;
  gn_regid->tag_number = 8;
  gn_regid->encoding_type = IMPLICIT;
  gn_regid->value_type = OBJECT_IDENTIFIER;
  gn_regid->required = true;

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
asn1_type_t *x509_general_names_definition()
{
  asn1_type_t *general_names = create_field();
  general_names->name = "GeneralNames";
  general_names->value_type = SEQUENCE;
  general_names->pc = CONSTRUCTED;
  general_names->element_type = REFERENCE_TYPE;
  general_names->reference_type = "GeneralName";
  general_names->required = true;

  asn1_type_t *general_name=x509_general_name_definition();
  add_field(general_names, general_name);

  return general_names;
}

/*
id-ce-subjectAltName OBJECT IDENTIFIER ::= { id-ce 17 }

SubjectAltName ::= GeneralNames
 */
asn1_type_t *x509_san_definition()
{
  asn1_type_t *san = create_field();
  san->name = "SubjectAltName";
  san->value_type = REFERENCE_TYPE;
  san->pc = CONSTRUCTED;
  san->reference_type = "GeneralNames";
  san->required = true;

  asn1_type_t *general_names=x509_general_names_definition();

  add_field(san, general_names);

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
asn1_type_t *x509_extensions_key_identifier_definition()
{
  asn1_type_t *authority_key_identifier = create_field();
  authority_key_identifier->name = "AuthorityKeyIdentifier";
  authority_key_identifier->value_type = SEQUENCE;
  authority_key_identifier->pc = CONSTRUCTED;
  authority_key_identifier->required = true;

  asn1_type_t *aki_keyid = create_field();
  aki_keyid->name = "keyIdentifier";
  aki_keyid->tag_class = CONTEXT_SPECIFIC;
  aki_keyid->tag_number = 0;
  aki_keyid->encoding_type = IMPLICIT;
  aki_keyid->value_type = OCTET_STRING;
  aki_keyid->required = false;

  asn1_type_t *aki_issuer = create_field();
  aki_issuer->name = "authorityCertIssuer";
  aki_issuer->tag_class = CONTEXT_SPECIFIC;
  aki_issuer->tag_number = 1;
  aki_issuer->encoding_type = IMPLICIT;
  aki_issuer->value_type = REFERENCE_TYPE;
  aki_issuer->reference_type = "GeneralNames";
  aki_issuer->pc = CONSTRUCTED;
  aki_issuer->required = false;

  asn1_type_t *general_names=x509_general_names_definition();
  add_field(aki_issuer, general_names);

  asn1_type_t *aki_serial = create_field();
  aki_serial->name = "authorityCertSerialNumber";
  aki_serial->tag_class = CONTEXT_SPECIFIC;
  aki_serial->tag_number = 2;
  aki_serial->encoding_type = IMPLICIT;
  aki_serial->value_type = INTEGER;
  aki_serial->required = false;


  add_field(authority_key_identifier, aki_keyid);
  add_field(authority_key_identifier, aki_issuer);
  add_field(authority_key_identifier, aki_serial);

  return authority_key_identifier;
}

void decode_basic_constraints(asn1_value_t *fv)
{
  asn1_type_t *field_basic_constraints=x509_extensions_basic_constraints_definition();
  asn1_type_t *field_key_identifier=x509_extensions_key_identifier_definition();
  asn1_value_t *extnID=NULL;
  asn1_value_t *parent=fv->parent;
  for(int i=0; i<parent->count; i++){
    asn1_value_t *child_val=parent->children[i];
    asn1_type_t *child_field=child_val->field;
    if(strcmp(child_field->name,"extnID")==0){
      oid_t *oid=child_val->value.oid;
      char *oid_str =oid_to_str(oid);
      if(strcmp(oid_str,"2.5.29.19")==0) {
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_basic_constraints,root,&out);
        if(is_valid){
          add_field_value(fv,out);
        }
      }
      if(strcmp(oid_str,"2.5.29.35")==0) {
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_key_identifier,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_key_identifier,out);
        if(is_valid){
          add_field_value(fv,out);
        }
      }
      if(strcmp(oid_str,"2.5.29.15")==0) {
        asn1_type_t *field_key_usage=x509_extensions_key_usage_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_key_usage,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_key_usage,out);
        if(is_valid){
          add_field_value(fv,out);
        }
      }
      if(strcmp(oid_str,"2.5.29.37")==0) {
        asn1_type_t *field_ext_key_usage=x509_extensions_extended_key_usage_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_ext_key_usage,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_ext_key_usage,out);
        if(is_valid){
          add_field_value(fv,out);
        }
      }
      if(strcmp(oid_str,"2.5.29.17")==0) {
        asn1_type_t *field_san=x509_san_definition();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_san,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_san,out);
        if(is_valid){
          add_field_value(fv,out);
        }
      }
      if(strcmp(oid_str,"1.3.6.1.5.5.7.1.1")==0) {
        asn1_type_t *field_auth_info_access=x509_extensions_authority_info_access();
        asn1_value_t *out=NULL;
        der_element_t *root = NULL;
        der_decode_status_t parse_result= der_element_decode(fv->tlv->value,fv->tlv->value_len,&root);
        bool is_valid=validate_schema(field_auth_info_access,root,&out);
        print_debug(is_valid,fv->tlv->value,fv->tlv->value_len,root,field_auth_info_access,out);
        if(is_valid){
          add_field_value(fv,out);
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

  asn1_value_t *extensionsNode=find_child_value(tbsCertNode,"extensions");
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
    asn1_type_t *field_ecdsa_sig=x509_ecdsa_sig_value();
    asn1_value_t *out=NULL;
    uint8_t *buf=signatureNode->value.bitstring->data;
		der_element_t *root = NULL;
		der_decode_status_t parse_result= der_element_decode(buf+1,signatureNode->tlv->value_len-1,&root);
    bool is_valid=validate_schema(field_ecdsa_sig,root,&out);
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
