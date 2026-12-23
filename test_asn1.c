#include "asn1.h"
#include "der.h"
#include "der_test.h"
#include "der_view.h"
#include "test-framework/unity.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ARRAY_LEN(arr) (sizeof(arr) / sizeof(arr[0]))
#define CASE(result, ...)                                                      \
  {(uint8_t[]){__VA_ARGS__}, sizeof((uint8_t[]){__VA_ARGS__}), result}

typedef struct {
  uint8_t *data;
  size_t len;
  bool result;
} test_case;

void setUp(void) {}

void tearDown(void) {}

/*
   AlgorithmIdentifier ::= SEQUENCE {
   algorithm   OBJECT IDENTIFIER,
   parameters  ANY DEFINED BY algorithm OPTIONAL
   }
   */
static void test_add_field(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "AlgorithmIdentifier";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "algorithm";
  field1.value_type = ASN1_OBJECT_IDENTIFIER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "parameters";
  field2.value_type = ASN1_ANY;
  field2.context.required = false;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  TEST_ASSERT_EQUAL_INT(2, parent_field.count);
}

static void test_oid_only(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "AlgorithmIdentifier";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "algorithm";
  field1.value_type = ASN1_OBJECT_IDENTIFIER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "parameters";
  field2.value_type = ASN1_ANY;
  field2.context.required = false;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  uint8_t buf[] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86,
                   0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
  size_t len = ARRAY_LEN(buf);
  der_element_t *root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &root);

  asn1_value_t *out = NULL;
  bool is_valid = validate_der(&parent_field, root,parent_field.context);
  // print_debug(is_valid, buf, len, root, &parent_field, out);

  TEST_ASSERT_TRUE(is_valid);
}

static void test_invalid_null_first(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "AlgorithmIdentifier";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "algorithm";
  field1.value_type = ASN1_OBJECT_IDENTIFIER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "parameters";
  field2.value_type = ASN1_ANY;
  field2.context.required = false;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  uint8_t buf[] = {0x30, 0x0C, 0x05, 0x00, 0x06, 0x08, 0x2A,
                   0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
  size_t len = ARRAY_LEN(buf);
  der_element_t *root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &root);

  asn1_value_t *out = NULL;
  bool is_valid = validate_der(&parent_field, root, parent_field.context);
  // print_debug(is_valid, buf, len, root, &parent_field, out);

  TEST_ASSERT_FALSE(is_valid);
}

/*
   AlgorithmIdentifier  ::=  SEQUENCE  {
   algorithm               OBJECT IDENTIFIER,
   parameters              ANY DEFINED BY algorithm OPTIONAL
   */
static void test_validate(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "AlgorithmIdentifier";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "algorithm";
  field1.value_type = ASN1_OBJECT_IDENTIFIER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "parameters";
  field2.value_type = ASN1_ANY;
  field2.context.required = false;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  test_case cases[] = {
      CASE(true, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
           0x03, 0x02), // 0
      CASE(true, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
           0x01, 0x01, 0x01, 0x05, 0x00), // 1
      CASE(true, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
           0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01,
           0x07), // 2
      CASE(false, 0x30, 0x0C, 0x05, 0x00, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
           0x3D, 0x04, 0x03, 0x02), // 3
      CASE(false, 0x30, 0x0E, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
           0x03, 0x02, 0x05, 0x00, 0x05, 0x00),  // 4
      CASE(false, 0x30, 0x03, 0x02, 0x01, 0x01), // 5
      CASE(true, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
           0x03, 0x02, 0x30, 0x00), // 6
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);

    char msg[40];
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent_field, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   TBSCertificate ::= SEQUENCE {
   version         [0] EXPLICIT INTEGER DEFAULT v1,
   serialNumber        INTEGER,
   ....
   ....
   */
static void test_validate_explicit(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "TBSCertificate";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "version";
  field1.context.tag_number = 0;
  field1.context.required = false;
  field1.context.tagging_method = EXPLICIT;
  field1.value_type = ASN1_INTEGER;
  field1.context.has_default = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "serialNumber";
  field2.value_type = ASN1_INTEGER;
  field2.context.required = true;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  test_case cases[] = {
      CASE(true, 0x30, 0x03, 0x02, 0x01, 0x01), // 0
      CASE(true, 0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
           0x05), // 1
      CASE(true, 0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x00, 0x02, 0x01,
           0x01), // 2
      CASE(true, 0x30, 0x09, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x01,
           0x00),                                                  // 3
      CASE(false, 0x30, 0x06, 0x80, 0x01, 0x02, 0x02, 0x01, 0x01), // 4
      CASE(false, 0x30, 0x08, 0x60, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
           0x01), // 5
      CASE(true, 0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
           0x01), // 6
      CASE(false, 0x30, 0x08, 0xA0, 0x03, 0x05, 0x01, 0xFF, 0x02, 0x01,
           0x01),                                            // 7
      CASE(false, 0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x02), // 8
      CASE(false, 0x30, 0x08, 0x02, 0x01, 0x01, 0xA0, 0x03, 0x02, 0x01,
           0x02), // 9
      CASE(false, 0x30, 0x0D, 0xA0, 0x03, 0x02, 0x01, 0x02, 0xA0, 0x03, 0x02,
           0x01, 0x02, 0x02, 0x01, 0x01), // 10
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent_field, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   TBSCertificate  ::=  SEQUENCE  {
   serialNumber         CertificateSerialNumber,
   issuerUniqueID  [1]  IMPLICIT UniqueIdentifier OPTIONAL,
   -- If present, version MUST be v2 or v3
   subjectUniqueID [2]  IMPLICIT UniqueIdentifier OPTIONAL,
   -- If present, version MUST be v2 or v3
   */
static void test_validate_implicit(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "TBSCertificate";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "serialNumber";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "issuerUniqueID";
  field2.context.tag_number = 1;
  field2.context.required = false;
  field2.context.tagging_method = IMPLICIT;
  field2.value_type = ASN1_BIT_STRING;

  asn1_type_definition_t field3 = {0};
  field3.name = "subjectUniqueID";
  field3.context.tag_number = 2;
  field3.context.required = false;
  field3.context.tagging_method = IMPLICIT;
  field3.value_type = ASN1_BIT_STRING;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);
  add_field(&parent_field, &field3);

  test_case cases[] = {
      CASE(true, 0x30, 0x0B, 0x02, 0x01, 0x64, 0x81, 0x02, 0x04, 0xC0, 0x82,
           0x02, 0x04, 0xA0),                                           // 0
      CASE(true, 0x30, 0x07, 0x02, 0x01, 0x64, 0x81, 0x02, 0x04, 0xC0), // 1
      CASE(true, 0x30, 0x07, 0x02, 0x01, 0x64, 0x81, 0x02, 0x04, 0xC0), // 2
      CASE(false, 0x30, 0x0F, 0x02, 0x01, 0x64, 0xA1, 0x04, 0x03, 0x02, 0x04,
           0xC0, 0xA2, 0x04, 0x03, 0x02, 0x04, 0xA0), // 3
      CASE(false, 0x30, 0x0B, 0x02, 0x01, 0x64, 0x83, 0x02, 0x04, 0xC0, 0x82,
           0x02, 0x04, 0xA0), // 4
      CASE(false, 0x30, 0x0B, 0x02, 0x01, 0x64, 0x82, 0x02, 0x04, 0xA0, 0x81,
           0x02, 0x04, 0xC0), // 5
      CASE(false, 0x30, 0x0B, 0x02, 0x01, 0x64, 0x81, 0x02, 0x04, 0xC0, 0x81,
           0x02, 0x04, 0xC0),                                            // 6
      CASE(false, 0x30, 0x07, 0x02, 0x01, 0x64, 0xA1, 0x02, 0x04, 0xC0), // 7
      CASE(true, 0x30, 0x07, 0x02, 0x01, 0x64, 0x81, 0x02, 0x08, 0xFF),  // 8
      CASE(true, 0x30, 0x06, 0x02, 0x01, 0x64, 0x81, 0x01, 0xFF),        // 9
      CASE(false, 0x30, 0x0B, 0x02, 0x01, 0x64, 0x81, 0x02, 0x04, 0xC0, 0x83,
           0x02, 0x04, 0xA0) // 10
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent_field, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
TestImplicit ::= SEQUENCE {
  id        INTEGER,
  payload   [0] IMPLICIT Payload OPTIONAL
}
Payload ::= SEQUENCE {
  flag      BOOLEAN,
  value     INTEGER
}
*/
static void test_validate_implicit_sequence(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "TestImplicit";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "id";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "payload";
  field2.context.tag_number = 0;
  field2.context.required = false;
  field2.context.tagging_method = IMPLICIT;
  field2.value_type = ASN1_REFERENCE_TYPE;

  asn1_type_definition_t payload = {0};
  payload.name = "Payload";
  payload.value_type = ASN1_SEQUENCE;

  asn1_type_definition_t payload_flag = {0};
  payload_flag.name = "flag";
  payload_flag.value_type = ASN1_BOOLEAN;
  payload_flag.context.required = true;

  asn1_type_definition_t payload_value = {0};
  payload_value.name = "value";
  payload_value.value_type = ASN1_INTEGER;
  payload_value.context.required = true;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  add_field(&payload, &payload_flag);
  add_field(&payload, &payload_value);

  //add_field(&field2, &payload);
  field2.reference=&payload;

  test_case cases[] = {
      CASE(true, 0x30, 0x03, 0x02, 0x01, 0x05),
      CASE(true, 0x30, 0x0B, 0x02, 0x01, 0x05, 0xA0, 0x06, 0x01, 0x01, 0xFF,
           0x02, 0x01, 0x2A),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent_field, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
TestExplicit ::= SEQUENCE {
  id        INTEGER,
  payload   [0] EXPLICIT Payload OPTIONAL
}

Payload ::= SEQUENCE {
  flag      BOOLEAN,
  value     INTEGER
}
 */
static void test_validate_explicit_sequence(void) {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "TestExplicit";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "id";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "payload";
  field2.context.tag_number = 0;
  field2.context.required = false;
  field2.context.tagging_method = EXPLICIT;
  field2.value_type = ASN1_REFERENCE_TYPE;

  asn1_type_definition_t payload = {0};
  payload.name = "Payload";
  payload.value_type = ASN1_SEQUENCE;

  asn1_type_definition_t payload_flag = {0};
  payload_flag.name = "flag";
  payload_flag.value_type = ASN1_BOOLEAN;
  payload_flag.context.required = true;

  asn1_type_definition_t payload_value = {0};
  payload_value.name = "value";
  payload_value.value_type = ASN1_INTEGER;
  payload_value.context.required = true;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  add_field(&payload, &payload_flag);
  add_field(&payload, &payload_value);

  //add_field(&field2, &payload);
  field2.reference= &payload;

  test_case cases[] = {
      CASE(true, 0x30, 0x03, 0x02, 0x01, 0x05), // 0
      CASE(true, 0x30, 0x0D, 0x02, 0x01, 0x05, 0xA0, 0x08, 0x30, 0x06, 0x01,
           0x01, 0xFF, 0x02, 0x01, 0x2A), // 1
      CASE(false, 0x30, 0x0A, 0x02, 0x01, 0x05, 0x80, 0x05, 0x30, 0x03, 0x01,
           0x01, 0xFF), // 2
      CASE(false, 0x30, 0x08, 0x02, 0x01, 0x05, 0xA0, 0x03, 0x02, 0x01,
           0x2A), // 3
      CASE(false, 0x30, 0x0B, 0x02, 0x01, 0x05, 0xA0, 0x06, 0x01, 0x01, 0xFF,
           0x02, 0x01, 0x2A), // 4
      CASE(false, 0x30, 0x0A, 0x02, 0x01, 0x05, 0xA0, 0x05, 0x30, 0x04, 0x01,
           0x01, 0xFF), // 5
      CASE(false, 0x30, 0x0D, 0x02, 0x01, 0x05, 0xA0, 0x08, 0x30, 0x06, 0x02,
           0x01, 0x2A, 0x01, 0x01, 0xFF), // 6
      CASE(false, 0x30, 0x0D, 0x02, 0x01, 0x05, 0xA1, 0x08, 0x30, 0x06, 0x01,
           0x01, 0xFF, 0x02, 0x01, 0x2A), // 7
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);

    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    if (is_valid != tc.result) {
      print_field(&parent_field, 0);
      der_print_element_tree(root);
    }
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   Example ::= SEQUENCE {
   foo   INTEGER,
   bar   CHOICE {
   a UTF8String,
   b OBJECT IDENTIFIER,
   c SEQUENCE OF INTEGER
   }
   }
   */
static void test_validate_choice() {
  asn1_type_definition_t parent_field = {0};
  parent_field.name = "Example";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "foo";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "bar";
  field2.value_type = ASN1_CHOICE;
  field2.context.required = true;

  asn1_type_definition_t option1 = {0};
  option1.name = "a";
  option1.value_type = ASN1_UTF8String;

  asn1_type_definition_t option2 = {0};
  option2.name = "b";
  option2.value_type = ASN1_OBJECT_IDENTIFIER;

  asn1_type_definition_t option3 = {0};
  option3.name = "c";
  option3.value_type = ASN1_SEQUENCE_OF;

  asn1_type_definition_t o3i = {0};
  o3i.value_type = ASN1_INTEGER;
  o3i.context.required = true;
  o3i.context.has_default = false;

  add_field(&parent_field, &field1);
  add_field(&parent_field, &field2);

  add_field(&field2, &option1);
  add_field(&field2, &option2);
  add_field(&field2, &option3);

  add_field(&option3, &o3i);

  test_case cases[] = {
      CASE(true, 0x30, 0x08, 0x02, 0x01, 0x01, 0x0C, 0x03, 0x66, 0x6F, 0x6F),
      CASE(true, 0x30, 0x0A, 0x02, 0x01, 0x01, 0x06, 0x05, 0x2A, 0x86, 0x48,
           0x86, 0xF7),
      CASE(true, 0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x01),
      CASE(true, 0x30, 0x0C, 0x02, 0x01, 0x2A, 0x30, 0x07, 0x02, 0x01, 0x00,
           0x02, 0x02, 0xFF, 0x9C),
      CASE(false, 0x30, 0x03, 0x02, 0x01, 0x01),
      CASE(false, 0x30, 0x07, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01),
      CASE(false, 0x30, 0x10, 0x02, 0x01, 0x01, 0x06, 0x06, 0x2A, 0x86, 0x48,
           0x86, 0xF7, 0x0D, 0x0C, 0x03, 0x66, 0x6F, 0x6F),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    if (is_valid != tc.result) {
      print_field(&parent_field, 0);
      der_print_element_tree(root);
    }
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   AlgorithmIdentifier ::= SEQUENCE {
   algorithm   OBJECT IDENTIFIER,
   parameters  ANY DEFINED BY algorithm OPTIONAL
   }
   SubjectPublicKeyInfo ::= SEQUENCE {
   algorithm            AlgorithmIdentifier,
   subjectPublicKey     BIT STRING
   }
   */
static void test_validate_nested_fields() {
  asn1_type_definition_t algo_field = {0};
  algo_field.name = "AlgorithmIdentifier";
  algo_field.value_type = ASN1_SEQUENCE;
  algo_field.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "algorithm";
  field1.value_type = ASN1_OBJECT_IDENTIFIER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "parameters";
  field2.value_type = ASN1_ANY;
  field2.context.required = false;

  asn1_type_definition_t parent_field = {0};
  parent_field.name = "SubjectPublicKeyInfo";
  parent_field.value_type = ASN1_SEQUENCE;
  parent_field.context.required = true;

  asn1_type_definition_t field4 = {0};
  field4.name = "algorithm";
  field4.value_type = ASN1_REFERENCE_TYPE;
  field4.context.required = true;

  asn1_type_definition_t field3 = {0};
  field3.name = "subjectPublicKey";
  field3.context.required = true;
  field3.value_type = ASN1_BIT_STRING;

  add_field(&algo_field, &field1);
  add_field(&algo_field, &field2);

  //add_field(&field4, &algo_field);
  field4.reference= &algo_field;

  add_field(&parent_field, &field4);
  add_field(&parent_field, &field3);

  test_case cases[] = {
      CASE(true, 0x30, 0x11, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
           0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x00),
      CASE(true, 0x30, 0x12, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
           0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x01, 0x00),
      CASE(false, 0x30, 0x03, 0x03, 0x01, 0x00, 0x00),
      CASE(false, 0x30, 0x11, 0x03, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
           0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00),
      CASE(false, 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
           0x01, 0x01, 0x01, 0x03, 0x00),
      CASE(false, 0x30, 0x09, 0x30, 0x03, 0x05, 0x01, 0x00, 0x03, 0x01, 0x00,
           0x00),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent_field, root, parent_field.context);
    if (is_valid != tc.result) {
      print_field(&parent_field, 0);
      der_print_element_tree(root);
    }
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   Numbers ::= SEQUENCE OF INTEGER
   */
static void test_validate_sequence_of() {
  asn1_type_definition_t parent = {0};
  parent.name = "Numbers";
  parent.value_type = ASN1_SEQUENCE_OF;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;
  field1.context.has_default = false;

  add_field(&parent, &field1);

  test_case cases[] = {
      CASE(true, 0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01,
           0x03),
      CASE(false, 0x30, 0x09, 0x02, 0x01, 0x01, 0x0C, 0x01, 'A', 0x02, 0x01,
           0x02),
      CASE(true, 0x30, 0x00),
      CASE(false, 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent, root, parent.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
Name ::= SEQUENCE OF RelativeDistinguishedName
RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue
AttributeTypeAndValue ::= SEQUENCE {
  type    OBJECT IDENTIFIER,
  value   ANY
}
*/
static void test_validate_set_of() {
  asn1_type_definition_t parent = {0};
  parent.name = "Name";
  parent.value_type = ASN1_SEQUENCE_OF;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "RelativeDistinguishedName";
  field1.value_type = ASN1_SET_OF;

  asn1_type_definition_t field2 = {0};
  field2.name = "AttributeTypeAndValue";
  field2.value_type = ASN1_SEQUENCE;
  field2.context.required = true;

  asn1_type_definition_t field3 = {0};
  field3.name = "type";
  field3.value_type = ASN1_OBJECT_IDENTIFIER;
  field3.context.required = true;

  asn1_type_definition_t field4 = {0};
  field4.name = "value";
  field4.value_type = ASN1_ANY;
  field4.context.required = true;

  add_field(&parent, &field1);
  add_field(&field1, &field2);
  add_field(&field2, &field3);
  add_field(&field2, &field4);

  test_case cases[] = {
      CASE(true, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04,
           0x03, 0x0C, 0x08, 0x4A, 0x6F, 0x68, 0x6E, 0x20, 0x44, 0x6F, 0x65),
      CASE(true, 0x30, 0x1E, 0x31, 0x1C, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04,
           0x03, 0x0C, 0x08, 0x4A, 0x6F, 0x68, 0x6E, 0x20, 0x44, 0x6F, 0x65,
           0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x02, 0x43, 0x41),
      CASE(true, 0x30, 0x0B, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04,
           0x03, 0x0C, 0x00),
      CASE(true, 0x30, 0x0E, 0x31, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04,
           0x06, 0x13, 0x03, 0x55, 0x53, 0x41),
      CASE(false, 0x31, 0x13, 0x31, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04,
           0x03, 0x0C, 0x08, 0x4A, 0x6F, 0x68, 0x6E, 0x20, 0x44, 0x6F, 0x65),
      CASE(false, 0x30, 0x13, 0x30, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04,
           0x03, 0x0C, 0x08, 0x4A, 0x6F, 0x68, 0x6E, 0x20, 0x44, 0x6F, 0x65),
      CASE(false, 0x30, 0x0E, 0x31, 0x0C, 0x30, 0x0A, 0x0C, 0x08, 0x4A, 0x6F,
           0x68, 0x6E, 0x20, 0x44, 0x6F, 0x65),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent, root, parent.context);
    // print_debug(is_valid, tc.data, tc.len, root, &parent, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   FinalTest ::= SEQUENCE {
   version         [0] EXPLICIT INTEGER DEFAULT 1,
   identifier      INTEGER,
   payload         Payload,
   attributes      SEQUENCE OF Attribute OPTIONAL
   }
   Payload ::= CHOICE {
   simple          INTEGER,
   complex         [1] IMPLICIT ComplexPayload
   }
   ComplexPayload ::= SEQUENCE {
   flag            BOOLEAN,
   values          SEQUENCE OF INTEGER,
   extra           [2] EXPLICIT UTF8String OPTIONAL
   }
   Attribute ::= SEQUENCE {
   type            OBJECT IDENTIFIER,
   value           AttributeValue
   }
   AttributeValue ::= CHOICE {
   intValue        INTEGER,
   strValue        UTF8String,
   binValue        OCTET STRING
   }
   */
static void test_validate_complex() {
  asn1_type_definition_t complex_payload = {0};
  complex_payload.name = "ComplexPayload";
  complex_payload.value_type = ASN1_SEQUENCE;
  complex_payload.context.required = true;

  asn1_type_definition_t cp_flag = {0};
  cp_flag.name = "flag";
  cp_flag.value_type = ASN1_BOOLEAN;
  cp_flag.context.required = true;

  asn1_type_definition_t cp_values = {0};
  cp_values.name = "values";
  cp_values.value_type = ASN1_SEQUENCE_OF;
  cp_values.context.required = true;

  asn1_type_definition_t integer = {0};
  integer.value_type = ASN1_INTEGER;
  integer.context.required = true;
  integer.context.has_default = false;

  add_field(&cp_values, &integer);

  asn1_type_definition_t cp_extra = {0};
  cp_extra.name = "extra";
  cp_extra.context.tag_number = 2;
  cp_extra.context.tagging_method = EXPLICIT;
  cp_extra.value_type = ASN1_UTF8String;
  cp_extra.context.required = false;

  add_field(&complex_payload, &cp_flag);
  add_field(&complex_payload, &cp_values);
  add_field(&complex_payload, &cp_extra);

  asn1_type_definition_t payload = {0};
  payload.name = "Payload";
  payload.value_type = ASN1_CHOICE;
  payload.context.required = true;

  asn1_type_definition_t payload_simple = {0};
  payload_simple.name = "simple";
  payload_simple.value_type = ASN1_INTEGER;

  asn1_type_definition_t payload_complex = {0};
  payload_complex.name = "complex";
  payload_complex.context.tag_number = 1;
  payload_complex.context.tagging_method = IMPLICIT;
  payload_complex.value_type = ASN1_REFERENCE_TYPE;

  add_field(&payload, &payload_simple);
  add_field(&payload, &payload_complex);

  //add_field(&payload_complex, &complex_payload);
  payload_complex.reference=&complex_payload;

  asn1_type_definition_t attribute_value = {0};
  attribute_value.name = "AttributeValue";
  attribute_value.value_type = ASN1_CHOICE;
  attribute_value.context.required = true;

  asn1_type_definition_t av_int = {0};
  av_int.name = "intValue";
  av_int.value_type = ASN1_INTEGER;

  asn1_type_definition_t av_str = {0};
  av_str.name = "strValue";
  av_str.value_type = ASN1_UTF8String;

  asn1_type_definition_t av_bin = {0};
  av_bin.name = "binValue";
  av_bin.value_type = ASN1_OCTET_STRING;

  add_field(&attribute_value, &av_int);
  add_field(&attribute_value, &av_str);
  add_field(&attribute_value, &av_bin);

  asn1_type_definition_t attribute = {0};
  attribute.name = "Attribute";
  attribute.value_type = ASN1_SEQUENCE;
  attribute.context.required = true;

  asn1_type_definition_t attr_type = {0};
  attr_type.name = "type";
  attr_type.value_type = ASN1_OBJECT_IDENTIFIER;
  attr_type.context.required = true;

  asn1_type_definition_t attr_value = {0};
  attr_value.name = "value";
  attr_value.value_type = ASN1_REFERENCE_TYPE;
  attr_value.context.required = true;

  add_field(&attribute, &attr_type);
  add_field(&attribute, &attr_value);

  //add_field(&attr_value, &attribute_value);
  attr_value.reference= &attribute_value;

  asn1_type_definition_t final_test = {0};
  final_test.name = "FinalTest";
  final_test.value_type = ASN1_SEQUENCE;
  final_test.context.required = true;

  asn1_type_definition_t ft_version = {0};
  ft_version.name = "version";
  ft_version.context.tag_number = 0;
  ft_version.context.tagging_method = EXPLICIT;
  ft_version.value_type = ASN1_INTEGER;
  ft_version.context.required = false;
  ft_version.context.has_default = true;

  asn1_type_definition_t ft_identifier = {0};
  ft_identifier.name = "identifier";
  ft_identifier.value_type = ASN1_INTEGER;
  ft_identifier.context.required = true;

  asn1_type_definition_t ft_payload = {0};
  ft_payload.name = "payload";
  ft_payload.value_type = ASN1_REFERENCE_TYPE;
  ft_payload.context.required = true;

  asn1_type_definition_t ft_attributes = {0};
  ft_attributes.name = "attributes";
  ft_attributes.value_type = ASN1_SEQUENCE_OF;
  ft_attributes.context.required = false;

  add_field(&final_test, &ft_version);
  add_field(&final_test, &ft_identifier);
  add_field(&final_test, &ft_payload);
  add_field(&final_test, &ft_attributes);

  add_field(&ft_attributes, &attribute);

  ft_payload.reference= &payload;
  //add_field(&ft_payload, &payload);

  // TODO:add some negative test cases
  test_case cases[] = {
      CASE(true, 0x30, 0x06, 0x02, 0x01, 0x2A, 0x02, 0x01, 0x05),
      CASE(true, 0x30, 0x0B, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x2A,
           0x02, 0x01, 0x05),
      CASE(true, 0x30, 0x10, 0x02, 0x01, 0x01, 0xA1, 0x0B, 0x01, 0x01, 0xFF,
           0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02),
  };

  int len = ARRAY_LEN(cases);
  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;
    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);
    char msg[40] = {0};
    snprintf(msg, 20, "case=%d\n", i);
    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&final_test, root, final_test.context);
    // print_debug(is_valid, tc.data, tc.len, root, &final_test, out);
    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   Example ::= SEQUENCE {
   a INTEGER,
   b INTEGER
   }
   */
static void test_bind_sequence() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SEQUENCE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_INTEGER;
  field2.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);

  uint8_t buf[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root, parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field1);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->tlv, tlv_root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &field2);
}

/*
   Example ::= SEQUENCE {
   a INTEGER,
   b INTEGER OPTIONAL,
   c INTEGER
   }
   */
static void test_bind_sequence_with_optional() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SEQUENCE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_INTEGER;
  field2.context.required = false;

  asn1_type_definition_t field3 = {0};
  field3.name = "c";
  field3.value_type = ASN1_INTEGER;
  field3.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);
  add_field(&parent, &field3);

  uint8_t buf[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field1);
  TEST_ASSERT_EQUAL_PTR(NULL, value->children[1]->tlv);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &field2);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->tlv, tlv_root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->field, &field3);
}

/*
   Example ::= SEQUENCE {
   a INTEGER,
   b INTEGER DEFAULT 5,
   c INTEGER
   }
   */
static void test_bind_sequence_with_default() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SEQUENCE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_INTEGER;
  field2.context.required = true;
  field2.context.has_default = true;

  asn1_type_definition_t field3 = {0};
  field3.name = "c";
  field3.value_type = ASN1_INTEGER;
  field3.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);
  add_field(&parent, &field3);

  uint8_t buf[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field1);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->tlv, NULL);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &field2);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->tlv, tlv_root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->field, &field3);
}

/*
Example ::= CHOICE {
  a INTEGER,
  b OCTET STRING
}
*/
static void test_bind_choice() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_CHOICE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_OCTET_STRING;
  field2.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);

  uint8_t buf[] = {0x02, 0x01, 0x05};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field1);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root);
}

/*
Example ::= CHOICE {
  a INTEGER,
  b SEQUENCE {
    x INTEGER,
    y INTEGER
  }
}
*/
static void test_bind_choice_with_sequence() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_CHOICE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_SEQUENCE;
  field2.context.required = true;

  asn1_type_definition_t field3 = {0};
  field3.name = "x";
  field3.value_type = ASN1_INTEGER;
  field3.context.required = true;

  asn1_type_definition_t field4 = {0};
  field4.name = "y";
  field4.value_type = ASN1_INTEGER;
  field4.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);

  add_field(&field2, &field3);
  add_field(&field2, &field4);

  uint8_t buf[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field2);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root);
}

/*
   Example ::= CHOICE {
   a [0] EXPLICIT INTEGER,
   b [1] EXPLICIT INTEGER
   }
   */
static void test_bind_choice_with_explicit() {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_CHOICE;
  parent.context.required = true;

  asn1_type_definition_t field1 = {0};
  field1.name = "a";
  field1.value_type = ASN1_INTEGER;
  field1.context.tagging_method = EXPLICIT;
  field1.context.tag_number = 0;
  field1.context.required = true;

  asn1_type_definition_t field2 = {0};
  field2.name = "b";
  field2.value_type = ASN1_INTEGER;
  field2.context.tagging_method = EXPLICIT;
  field2.context.tag_number = 1;
  field2.context.required = true;

  add_field(&parent, &field1);
  add_field(&parent, &field2);

  uint8_t buf[] = {0xA1, 0x03, 0x02, 0x01, 0x05};
  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &parent, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &parent);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &field2);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root);
}

/*
TestImplicit ::= SEQUENCE {
  id        INTEGER,
  payload   [0] IMPLICIT Payload OPTIONAL
}
Payload ::= SEQUENCE {
  flag      BOOLEAN,
  value     INTEGER
}
*/
static void test_bind_implicit_sequence(void) {
  asn1_type_definition_t test_sequence_type = {0};
  test_sequence_type.name = "TestImplicit";
  test_sequence_type.value_type = ASN1_SEQUENCE;
  test_sequence_type.context.required = true;

  asn1_type_definition_t id_field = {0};
  id_field.name = "id";
  id_field.value_type = ASN1_INTEGER;
  id_field.context.required = true;

  asn1_type_definition_t payload_ref_field = {0};
  payload_ref_field.name = "payload";
  payload_ref_field.context.tag_number = 0;
  payload_ref_field.context.required = false;
  payload_ref_field.context.tagging_method = IMPLICIT;
  payload_ref_field.value_type = ASN1_REFERENCE_TYPE;

  asn1_type_definition_t payload = {0};
  payload.name = "Payload";
  payload.value_type = ASN1_SEQUENCE;

  asn1_type_definition_t payload_flag = {0};
  payload_flag.name = "flag";
  payload_flag.value_type = ASN1_BOOLEAN;
  payload_flag.context.required = true;

  asn1_type_definition_t payload_value = {0};
  payload_value.name = "value";
  payload_value.value_type = ASN1_INTEGER;
  payload_value.context.required = true;

  add_field(&test_sequence_type, &id_field);
  add_field(&test_sequence_type, &payload_ref_field);

  add_field(&payload, &payload_flag);
  add_field(&payload, &payload_value);

  payload_ref_field.reference= &payload;
  //add_field(&payload_ref_field, &payload);

  uint8_t buf[] = {0x30, 0x0B, 0x02, 0x01, 0x05, 0xA0, 0x06,
                   0x01, 0x01, 0xFF, 0x02, 0x01, 0x2A};

  int len = ARRAY_LEN(buf);
  der_element_t *root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &root);
  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&test_sequence_type, root, test_sequence_type.context);
  bind_schema(&test_sequence_type,test_sequence_type.context, root, &value);
  //print_debug(is_valid, buf, len, root, &test_sequence_type, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &test_sequence_type);
  TEST_ASSERT_EQUAL_INT(2, value->count);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &id_field);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &payload_ref_field);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->tlv, root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[0]->field,
                        &payload_flag);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[0]->tlv,
                        root->children[1]->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[1]->field,
                        &payload_value);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[1]->tlv,
                        root->children[1]->children[1]);
}

/*
Validity ::= SEQUENCE {
  notBefore ::= Time,
  notAfter  ::= Time
}

Time ::= CHOICE {
  utcTime        UTCTime,
  generalTime    GeneralizedTime
}
*/
static void test_bind_validity_choice_utctime() {
  asn1_type_definition_t validity = {0};
  validity.name = "Validity";
  validity.value_type = ASN1_SEQUENCE;
  validity.context.required = true;

  asn1_type_definition_t notBefore_ref = {0};
  notBefore_ref.name = "notBefore";
  notBefore_ref.value_type = ASN1_REFERENCE_TYPE;
  notBefore_ref.context.required = true;

  asn1_type_definition_t notAfter_ref = {0};
  notAfter_ref.name = "notAfter";
  notAfter_ref.value_type = ASN1_REFERENCE_TYPE;
  notAfter_ref.context.required = true;

  asn1_type_definition_t time_choice = {0};
  time_choice.name = "Time";
  time_choice.value_type = ASN1_CHOICE;
  time_choice.context.required = true;

  asn1_type_definition_t utcTime = {0};
  utcTime.name = "utcTime";
  utcTime.value_type = ASN1_UTCTime;
  utcTime.context.required = true;

  asn1_type_definition_t generalTime = {0};
  generalTime.name = "generalTime";
  generalTime.value_type = ASN1_GeneralizedTime;
  generalTime.context.required = true;

  add_field(&validity, &notBefore_ref);
  add_field(&validity, &notAfter_ref);

  add_field(&time_choice, &utcTime);
  add_field(&time_choice, &generalTime);

  notBefore_ref.reference= &time_choice;
  //add_field(&notBefore_ref, &time_choice);
  notAfter_ref.reference= &time_choice;
  //add_field(&notAfter_ref, &time_choice);

  uint8_t buf[] = {0x30, 0x1E, 0x17, 0x0D, '2', '5', '1',  '2',  '1', '6', '1',
                   '9',  '3',  '9',  '3',  '2', 'Z', 0x17, 0x0D, '2', '6', '0',
                   '3',  '1',  '6',  '1',  '8', '3', '2',  '4',  '4', 'Z'};

  size_t len = ARRAY_LEN(buf);

  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);

  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&validity, tlv_root, validity.context);
  bind_schema(&validity,validity.context, tlv_root, &value);

  //print_debug(is_valid, buf, len, tlv_root, &validity, value);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &validity);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->children[0]->field, &time_choice);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->children[0]->field, &time_choice);

  TEST_ASSERT_EQUAL_PTR(value->children[0]->children[0]->children[0]->field,
                        &utcTime);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->children[0]->children[0]->tlv,
                        tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[0]->field,
                        &utcTime);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->children[0]->children[0]->tlv,
                        tlv_root->children[1]);
}

/*
  TestSeq ::= SEQUENCE {
    id         INTEGER,
    extensions [3] EXPLICIT ANY OPTIONAL,
    tail       INTEGER
  }
*/
static void test_explicit_any_consumption() {
  asn1_type_definition_t test_seq = {0};
  test_seq.name = "TestSeq";
  test_seq.value_type = ASN1_SEQUENCE;
  test_seq.context.required = true;

  asn1_type_definition_t id = {0};
  id.name = "id";
  id.value_type = ASN1_INTEGER;
  id.context.required = true;

  asn1_type_definition_t extensions = {0};
  extensions.name = "extensions";
  extensions.context.tag_number = 3;
  extensions.context.tagging_method = EXPLICIT;
  extensions.value_type = ASN1_ANY;
  extensions.context.required = false;

  asn1_type_definition_t tail = {0};
  tail.name = "tail";
  tail.value_type = ASN1_INTEGER;
  tail.context.required = true;

  add_field(&test_seq, &id);
  add_field(&test_seq, &extensions);
  add_field(&test_seq, &tail);

  uint8_t buf[] = {0x30, 0x10, 0x02, 0x01, 0x01, 0xA3, 0x08, 0x30, 0x06,
                   0x02, 0x01, 0x2A, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02};
  size_t len = ARRAY_LEN(buf);

  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);

  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&test_seq, tlv_root, test_seq.context);
  bind_schema(&test_seq,test_seq.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &test_seq, value);

  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &test_seq);

  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &id);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &extensions);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->tlv, tlv_root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->field, &tail);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->tlv, tlv_root->children[2]);

  TEST_ASSERT_EQUAL(0, value->children[1]->count);
}

/*
KeyUsage ::=BIT STRING
}
*/
static void test_bind_simple_bit_string() {
  asn1_type_definition_t parent = {0};
  parent.name = "KeyUsage";
  parent.value_type = ASN1_BIT_STRING;
  parent.context.required = true;

  uint8_t buf[] = {0x03, 0x02, 0x07, 0x80};

  size_t len = ARRAY_LEN(buf);
  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);
  asn1_value_t *binding = NULL;
  bool is_valid = validate_der(&parent, tlv_root,parent.context);
  bind_schema(&parent,parent.context, tlv_root, &binding);
  //print_debug(is_valid, buf, len, tlv_root, &parent, binding);
  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(binding->field, &parent);
  TEST_ASSERT_EQUAL_PTR(binding->tlv, tlv_root);
}

/*
   FinalTest ::= SEQUENCE {
   version         [0] EXPLICIT INTEGER DEFAULT 1,
   identifier      INTEGER,
   payload         Payload,
   attributes      SEQUENCE OF Attribute OPTIONAL
   }
   Payload ::= CHOICE {
   simple          INTEGER,
   complex         [1] IMPLICIT ComplexPayload
   }
   ComplexPayload ::= SEQUENCE {
   flag            BOOLEAN,
   values          SEQUENCE OF INTEGER,
   extra           [2] EXPLICIT UTF8String OPTIONAL
   }
   Attribute ::= SEQUENCE {
   type            OBJECT IDENTIFIER,
   value           AttributeValue
   }
   AttributeValue ::= CHOICE {
   intValue        INTEGER,
   strValue        UTF8String,
   binValue        OCTET STRING
   }
   */
static void test_bind_complex() {
  asn1_type_definition_t complex_payload = {0};
  complex_payload.name = "ComplexPayload";
  complex_payload.value_type = ASN1_SEQUENCE;
  complex_payload.context.required = true;

  asn1_type_definition_t cp_flag = {0};
  cp_flag.name = "flag";
  cp_flag.value_type = ASN1_BOOLEAN;
  cp_flag.context.required = true;

  asn1_type_definition_t cp_values = {0};
  cp_values.name = "values";
  cp_values.value_type = ASN1_SEQUENCE_OF;
  cp_values.context.required = true;

  asn1_type_definition_t integer = {0};
  integer.value_type = ASN1_INTEGER;
  integer.context.required = true;
  integer.context.has_default = false;

  add_field(&cp_values, &integer);

  asn1_type_definition_t cp_extra = {0};
  cp_extra.name = "extra";
  cp_extra.context.tag_number = 2;
  cp_extra.context.tagging_method = EXPLICIT;
  cp_extra.value_type = ASN1_UTF8String;
  cp_extra.context.required = false;

  add_field(&complex_payload, &cp_flag);
  add_field(&complex_payload, &cp_values);
  add_field(&complex_payload, &cp_extra);

  asn1_type_definition_t payload = {0};
  payload.name = "Payload";
  payload.value_type = ASN1_CHOICE;
  payload.context.required = true;

  asn1_type_definition_t payload_simple = {0};
  payload_simple.name = "simple";
  payload_simple.value_type = ASN1_INTEGER;

  asn1_type_definition_t payload_complex = {0};
  payload_complex.name = "complex";
  payload_complex.context.tag_number = 1;
  payload_complex.context.tagging_method = IMPLICIT;
  payload_complex.value_type = ASN1_REFERENCE_TYPE;

  add_field(&payload, &payload_simple);
  add_field(&payload, &payload_complex);

  payload_complex.reference= &complex_payload;
  //add_field(&payload_complex, &complex_payload);

  asn1_type_definition_t attribute_value = {0};
  attribute_value.name = "AttributeValue";
  attribute_value.value_type = ASN1_CHOICE;
  attribute_value.context.required = true;

  asn1_type_definition_t av_int = {0};
  av_int.name = "intValue";
  av_int.value_type = ASN1_INTEGER;

  asn1_type_definition_t av_str = {0};
  av_str.name = "strValue";
  av_str.value_type = ASN1_UTF8String;

  asn1_type_definition_t av_bin = {0};
  av_bin.name = "binValue";
  av_bin.value_type = ASN1_OCTET_STRING;

  add_field(&attribute_value, &av_int);
  add_field(&attribute_value, &av_str);
  add_field(&attribute_value, &av_bin);

  asn1_type_definition_t attribute = {0};
  attribute.name = "Attribute";
  attribute.value_type = ASN1_SEQUENCE;
  attribute.context.required = true;

  asn1_type_definition_t attr_type = {0};
  attr_type.name = "type";
  attr_type.value_type = ASN1_OBJECT_IDENTIFIER;
  attr_type.context.required = true;

  asn1_type_definition_t attr_value = {0};
  attr_value.name = "value";
  attr_value.value_type = ASN1_REFERENCE_TYPE;
  attr_value.context.required = true;

  add_field(&attribute, &attr_type);
  add_field(&attribute, &attr_value);

  attr_value.reference= &attribute_value;
  //add_field(&attr_value, &attribute_value);

  asn1_type_definition_t final_test = {0};
  final_test.name = "FinalTest";
  final_test.value_type = ASN1_SEQUENCE;
  final_test.context.required = true;

  asn1_type_definition_t ft_version = {0};
  ft_version.name = "version";
  ft_version.context.tag_number = 0;
  ft_version.context.tagging_method = EXPLICIT;
  ft_version.value_type = ASN1_INTEGER;
  ft_version.context.required = false;
  ft_version.context.has_default = true;

  asn1_type_definition_t ft_identifier = {0};
  ft_identifier.name = "identifier";
  ft_identifier.value_type = ASN1_INTEGER;
  ft_identifier.context.required = true;

  asn1_type_definition_t payload_ref = {0};
  payload_ref.name = "payload";
  payload_ref.value_type = ASN1_REFERENCE_TYPE;
  payload_ref.context.required = true;

  asn1_type_definition_t ft_attributes = {0};
  ft_attributes.name = "attributes";
  ft_attributes.value_type = ASN1_SEQUENCE_OF;
  ft_attributes.context.required = false;

  add_field(&final_test, &ft_version);
  add_field(&final_test, &ft_identifier);
  add_field(&final_test, &payload_ref);
  add_field(&final_test, &ft_attributes);

  add_field(&ft_attributes, &attribute);

  payload_ref.reference= &payload;
  //add_field(&payload_ref, &payload);

  uint8_t buf[] = {0x30, 0x10, 0x02, 0x01, 0x01, 0xA1, 0x0B, 0x01, 0x01,
                   0xFF, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
  size_t len = ARRAY_LEN(buf);

  der_element_t *tlv_root = NULL;
  der_decode_status_t parse_result = der_element_decode(buf, len, &tlv_root);

  asn1_value_t *value = NULL;
  bool is_valid = validate_der(&final_test, tlv_root,final_test.context);
  bind_schema(&final_test,final_test.context, tlv_root, &value);
  //print_debug(is_valid, buf, len, tlv_root, &final_test, value);

  TEST_ASSERT_EQUAL(true, is_valid);

  TEST_ASSERT_EQUAL_PTR(value->field, &final_test);

  TEST_ASSERT_EQUAL_PTR(value->children[0]->field, &ft_version);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->field, &ft_identifier);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->field, &payload_ref);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->children[0]->field, &payload);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->children[0]->children[0]->field,
                        &payload_complex);
  TEST_ASSERT_EQUAL_PTR(value->children[2]
                            ->children[0]
                            ->children[0]
                            ->children[0]
                            ->children[0]
                            ->field,
                        &cp_flag);
  TEST_ASSERT_EQUAL_PTR(value->children[2]
                            ->children[0]
                            ->children[0]
                            ->children[0]
                            ->children[1]
                            ->field,
                        &cp_values);
  TEST_ASSERT_EQUAL_PTR(value->children[3]->field, &ft_attributes);
  // count of children of payload_complex
  TEST_ASSERT_EQUAL(1, value->children[2]->count);
  TEST_ASSERT_EQUAL(1, value->children[2]->children[0]->count);
  TEST_ASSERT_EQUAL(
      3, value->children[2]->children[0]->children[0]->children[0]->count);
  TEST_ASSERT_EQUAL(2,
                    value->children[2]->children[0]->children[0]->tlv->count);
  TEST_ASSERT_EQUAL_PTR(value->children[3]->field, &ft_attributes);
  TEST_ASSERT_EQUAL_PTR(value->children[0]->tlv, NULL);
  TEST_ASSERT_EQUAL_PTR(value->children[1]->tlv, tlv_root->children[0]);
  TEST_ASSERT_EQUAL_PTR(value->children[2]->tlv, tlv_root->children[1]);
  TEST_ASSERT_EQUAL_PTR(value->children[3]->tlv, NULL);

  TEST_ASSERT_EQUAL(0, value->children[1]->count);
  TEST_ASSERT_EQUAL(value->count, 4);
}

static void test_validate_tag(void) {
  typedef struct {
    asn1_type_t value_type;
    tagging_method_t tagging_method;
    int tag_number;
    der_element_t *der_element;
    bool expected;
  } tag_test_case_t;
  tag_test_case_t cases[] = {
      {ASN1_INTEGER, NONE, 0, DER_INTEGER(1, 2), true},                     // 0
      {ASN1_INTEGER, NONE, 0, DER_OBJECT_IDENTIFIER(2, 2), false},          // 1
      {ASN1_OBJECT_IDENTIFIER, NONE, 0, DER_OBJECT_IDENTIFIER(2, 2), true}, // 2
      {ASN1_SEQUENCE, NONE, 0, DER_SEQUENCE(5, 2), true},                   // 3
      {ASN1_SEQUENCE_OF, NONE, 0, DER_SEQUENCE(5, 2), true},                // 4
      {ASN1_SET, NONE, 0, DER_SET(5, 2), true},                             // 5
      {ASN1_SET_OF, NONE, 0, DER_SET(5, 2), true},                          // 6
      {ASN1_INTEGER, NONE, 0,
       DER_ELEMENT(UNIVERSAL, CONSTRUCTED, INTEGER, 2, 2), false}, // 7
      {ASN1_SEQUENCE, NONE, 0,
       DER_ELEMENT(UNIVERSAL, PRIMITIVE, SEQUENCE, 3, 2), false},        // 8
      {ASN1_INTEGER, IMPLICIT, 0, DER_CONTEXT_SPECIFIC(0, 2, 2), true},  // 9
      {ASN1_INTEGER, IMPLICIT, 0, DER_CONTEXT_SPECIFIC(1, 2, 2), false}, // 10
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
       true},                                                            // 11
      {ASN1_INTEGER, EXPLICIT, 0, DER_CONTEXT_SPECIFIC(0, 2, 2), false}, // 12
      {ASN1_SEQUENCE, IMPLICIT, 0, DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2),
       true},                                                             // 13
      {ASN1_SEQUENCE, IMPLICIT, 0, DER_CONTEXT_SPECIFIC(0, 2, 2), false}, // 14
      {ASN1_ANY, NONE, 0, DER_INTEGER(1, 2), true},                       // 15
      {ASN1_ANY, NONE, 0, DER_NULL(0, 2), true},                          // 16
      {ASN1_ANY, NONE, 0, DER_OBJECT_IDENTIFIER(2, 2), true},             // 17
      {ASN1_ANY, NONE, 0, DER_SEQUENCE(5, 2), true},                      // 18
      {ASN1_ANY, NONE, 0, DER_CONSTRUCTED(CONTEXT_SPECIFIC, 3, 3, 2),
       true}, // 19
      {ASN1_ANY, NONE, 0, DER_ELEMENT(APPLICATION, PRIMITIVE, BOOLEAN, 1, 1),
       true},                                                       // 20
      {ASN1_ANY, IMPLICIT, 0, DER_CONTEXT_SPECIFIC(0, 2, 2), true}, // 21
      {ASN1_ANY, IMPLICIT, 0, DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2),
       true},                                                        // 22
      {ASN1_ANY, IMPLICIT, 0, DER_CONTEXT_SPECIFIC(1, 2, 2), false}, // 23
      {ASN1_ANY, IMPLICIT, 0, DER_ELEMENT(UNIVERSAL, PRIMITIVE, 0, 2, 2),
       false}, // 24
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
       true},                                                        // 25
      {ASN1_ANY, EXPLICIT, 0, DER_CONTEXT_SPECIFIC(0, 2, 2), false}, // 26
      {ASN1_ANY, EXPLICIT, 0, DER_ELEMENT(UNIVERSAL, CONSTRUCTED, 0, 2, 2),
       false}, // 27
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
       true}, // 28
      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 1, 3, 2, DER_SEQUENCE(5, 2)),
       true}, // 29
      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 1, 3, 2, DER_SET(5, 2)), false}, // 30
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 2, 2, DER_NULL(0, 2)), true},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 7, 2, DER_SEQUENCE(5, 2)), true},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2,
                       DER_ELEMENT(APPLICATION, PRIMITIVE, 1, 1, 1)),
       true},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 1, 3, 2, DER_INTEGER(1, 2)), false},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(APPLICATION, 0, 3, 2, DER_INTEGER(1, 2)), false},
      {ASN1_ANY, EXPLICIT, 0, DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 0, 2),
       false},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 6, 2, DER_INTEGER(1, 2),
                       DER_NULL(0, 2)),
       false},
      {ASN1_INTEGER, EXPLICIT, 0, DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 0, 2),
       false},
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 6, 2, DER_INTEGER(1, 2),
                       DER_NULL(0, 2)),
       false},
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_NULL(0, 2)), false},
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2,
                       DER_ELEMENT(APPLICATION, PRIMITIVE, 2, 1, 1)),
       false},
      {ASN1_ANY, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2,
                       DER_ELEMENT(APPLICATION, PRIMITIVE, 2, 1, 1)),
       true},
      {ASN1_INTEGER, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2,
                       DER_ELEMENT(UNIVERSAL, CONSTRUCTED, INTEGER, 1, 2)),
       false},
      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 2, 3, 2, DER_SEQUENCE(1, 2)), false},
      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(APPLICATION, 1, 3, 2, DER_SEQUENCE(1, 2)), false},

      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 1, 3, 2,
                       DER_ELEMENT(APPLICATION, CONSTRUCTED, SEQUENCE, 1, 2)),
       false},

      {ASN1_SEQUENCE, EXPLICIT, 1,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 1, 3, 2,
                       DER_ELEMENT(UNIVERSAL, PRIMITIVE, SEQUENCE, 1, 2)),
       false},

      {ASN1_SEQUENCE_OF, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_SEQUENCE(1, 2)), true},

      {ASN1_SET_OF, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_SET(1, 2)), true},

      {ASN1_SEQUENCE_OF, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_SET(1, 2)), false},

      {ASN1_SET_OF, EXPLICIT, 0,
       DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_SEQUENCE(1, 2)), false},

  };

  for (size_t i = 0; i < ARRAY_LEN(cases); i++) {
    asn1_type_definition_t type_def = {0};
    type_def.value_type = cases[i].value_type;
    type_def.context.tagging_method = cases[i].tagging_method;
    type_def.context.tag_number = cases[i].tag_number;

    char msg[40] = {0};
    snprintf(msg, sizeof(msg), "validate_tag failed for test case %zu", i);
    der_element_t *element = cases[i].der_element;
    bool result = validate_tag(&type_def, element,type_def.context);
    TEST_ASSERT_EQUAL_INT_MESSAGE(cases[i].expected, result, msg);
  }
}

static void test_bind_sequence_of() {
  asn1_type_definition_t parent = {0};
  parent.name = "Numbers";
  parent.value_type = ASN1_SEQUENCE_OF;
  parent.context.required = true;

  asn1_type_definition_t item = {0};
  item.name = "Number";
  item.value_type = ASN1_INTEGER;
  item.context.required = true;

  add_field(&parent, &item);

  uint8_t data[] = {0x30, 0x09, 0x02, 0x01, 0x01, 0x02,
                    0x01, 0x02, 0x02, 0x01, 0x03};

  der_element_t *root = NULL;
  der_decode_status_t parse_result =
      der_element_decode(data, sizeof(data), &root);

  TEST_ASSERT_EQUAL(DER_DECODE_OK, parse_result);
  TEST_ASSERT_NOT_NULL(root);

  asn1_value_t *out = NULL;

  bool is_valid = validate_der(&parent, root, parent.context);
  bind_schema(&parent,parent.context, root, &out);

  TEST_ASSERT_TRUE(is_valid);
  TEST_ASSERT_NOT_NULL(out);

  TEST_ASSERT_EQUAL(ASN1_SEQUENCE_OF, out->field->value_type);
  TEST_ASSERT_EQUAL_PTR(&parent, out->field);
  TEST_ASSERT_EQUAL_PTR(root, out->tlv);

  TEST_ASSERT_EQUAL(3, out->count);

  for (size_t i = 0; i < out->count; i++) {
    TEST_ASSERT_NOT_NULL(out->children[i]);
    TEST_ASSERT_EQUAL(ASN1_INTEGER, out->children[i]->field->value_type);
    TEST_ASSERT_EQUAL_PTR(root->children[i], out->children[i]->tlv);
  }
}

/*
   Example ::= SEQUENCE {
       optionalPart SEQUENCE {
           flag BOOLEAN
       } OPTIONAL,

       requiredPart SEQUENCE {
           flag BOOLEAN
       }
   }
*/
static void test_validate_optional_structured_before_required(void) {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SEQUENCE;
  parent.context.required = true;

  asn1_type_definition_t optional_part = {0};
  optional_part.name = "optionalPart";
  optional_part.value_type = ASN1_SEQUENCE;
  optional_part.context.required = false;

  asn1_type_definition_t optional_flag = {0};
  optional_flag.name = "flag";
  optional_flag.value_type = ASN1_BOOLEAN;
  optional_flag.context.required = true;

  asn1_type_definition_t required_part = {0};
  required_part.name = "requiredPart";
  required_part.value_type = ASN1_SEQUENCE;
  required_part.context.required = true;

  asn1_type_definition_t required_flag = {0};
  required_flag.name = "flag";
  required_flag.value_type = ASN1_BOOLEAN;
  required_flag.context.required = true;

  add_field(&optional_part, &optional_flag);
  add_field(&required_part, &required_flag);

  add_field(&parent, &optional_part);
  add_field(&parent, &required_part);

  test_case cases[] = {
      CASE(true, 0x30, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF),
  };

  int len = ARRAY_LEN(cases);

  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];

    der_element_t *root = NULL;
    der_element_decode(tc.data, tc.len, &root);

    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent, root, parent.context);
    bind_schema(&parent,parent.context, root, &out);

    //print_debug(is_valid, tc.data, tc.len, root, &parent, out);

    TEST_ASSERT_EQUAL(tc.result, is_valid);
    TEST_ASSERT_EQUAL(2, out->count);

    TEST_ASSERT_NULL(out->children[0]->tlv);
    TEST_ASSERT_EQUAL(0, out->children[0]->count);

    TEST_ASSERT_NOT_NULL(out->children[1]->tlv);
    TEST_ASSERT_EQUAL(1, out->children[1]->count);
  }
}

/*
   Example ::= SEQUENCE {
       version    [0] EXPLICIT INTEGER DEFAULT 1,
       identifier INTEGER
   }
*/
static void test_validate_default_before_required(void) {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SEQUENCE;
  parent.context.required = true;

  asn1_type_definition_t version = {0};
  version.name = "version";
  version.value_type = ASN1_INTEGER;
  version.context.required = false;
  version.context.has_default = true;
  version.context.tagging_method = EXPLICIT;
  version.context.tag_number = 0;

  asn1_type_definition_t identifier = {0};
  identifier.name = "identifier";
  identifier.value_type = ASN1_INTEGER;
  identifier.context.required = true;

  add_field(&parent, &version);
  add_field(&parent, &identifier);

  test_case cases[] = {
      CASE(true, 0x30, 0x03, 0x02, 0x01, 0x05),
      CASE(true, 0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x05),
  };

  int len = ARRAY_LEN(cases);

  for (int i = 0; i < len; i++) {
    test_case tc = cases[i];

    der_element_t *root = NULL;
    der_element_decode(tc.data, tc.len, &root);

    char msg[40] = {0};
    snprintf(msg, sizeof(msg), "case=%d", i);

    asn1_value_t *out = NULL;
    bool is_valid = validate_der(&parent, root, parent.context);
    bind_schema(&parent,parent.context, root, &out);

    //print_debug(is_valid, tc.data, tc.len, root, &parent, out);

    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

/*
   Example ::= SET {
       number  INTEGER,
       enabled BOOLEAN
   }
*/
static void test_validate_set(void) {
  asn1_type_definition_t parent = {0};
  parent.name = "Example";
  parent.value_type = ASN1_SET;
  parent.context.required = true;

  asn1_type_definition_t number = {0};
  number.name = "number";
  number.value_type = ASN1_INTEGER;
  number.context.required = true;

  asn1_type_definition_t enabled = {0};
  enabled.name = "enabled";
  enabled.value_type = ASN1_BOOLEAN;
  enabled.context.required = true;

  add_field(&parent, &number);
  add_field(&parent, &enabled);

  test_case cases[] = {
      CASE(true, 0x31, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x2A),
      CASE(false, 0x31, 0x03, 0x01, 0x01, 0xFF),
      CASE(false, 0x31, 0x05, 0x01, 0x01, 0xFF, 0x05, 0x00),
      CASE(false, 0x31, 0x06, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x00),
  };

  for (size_t i = 0; i < ARRAY_LEN(cases); i++) {
    test_case tc = cases[i];
    der_element_t *root = NULL;

    der_decode_status_t parse_result =
        der_element_decode(tc.data, tc.len, &root);

    TEST_ASSERT_EQUAL(DER_DECODE_OK, parse_result);
    TEST_ASSERT_NOT_NULL(root);

    char msg[40] = {0};
    snprintf(msg, sizeof(msg), "case=%zu", i);

    bool is_valid = validate_der(&parent, root, parent.context);
    if (is_valid != tc.result) {
      print_field(&parent, 0);
      der_print_element_tree(root);
    }

    TEST_ASSERT_EQUAL_MESSAGE(tc.result, is_valid, msg);
  }
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_add_field);
  RUN_TEST(test_oid_only);
  RUN_TEST(test_invalid_null_first);
  RUN_TEST(test_validate);
  RUN_TEST(test_validate_explicit);
  RUN_TEST(test_validate_implicit);
  RUN_TEST(test_validate_implicit_sequence);
  RUN_TEST(test_validate_explicit_sequence);
  RUN_TEST(test_validate_choice);
  RUN_TEST(test_validate_nested_fields);
  RUN_TEST(test_validate_sequence_of);
  RUN_TEST(test_validate_set_of);
  RUN_TEST(test_validate_complex);
  RUN_TEST(test_bind_sequence);
  RUN_TEST(test_bind_sequence_with_optional);
  RUN_TEST(test_bind_sequence_with_default);
  RUN_TEST(test_bind_choice);
  RUN_TEST(test_bind_choice_with_sequence);
  RUN_TEST(test_bind_choice_with_explicit);
  RUN_TEST(test_bind_implicit_sequence);
  RUN_TEST(test_bind_validity_choice_utctime);
  RUN_TEST(test_explicit_any_consumption);
  RUN_TEST(test_bind_simple_bit_string);
  RUN_TEST(test_bind_complex);
  RUN_TEST(test_validate_tag);
  RUN_TEST(test_bind_sequence_of);
  RUN_TEST(test_validate_optional_structured_before_required);
  RUN_TEST(test_validate_default_before_required);
  //RUN_TEST(test_validate_set);
  return UNITY_END();
}
