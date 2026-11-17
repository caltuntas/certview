#include "test-framework/unity.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "der.h"
#define ARRAY_LEN(arr) (sizeof(arr)/sizeof(arr[0]))

void setUp(void)
{
}

void tearDown(void)
{
}

static void assert_der_element_tag(const der_element_t *actual,class_t expected_class,
    type_t expected_type,tag_number_t expected_tag_number)
{
  TEST_ASSERT_EQUAL_INT(actual->tag.class,expected_class);
  TEST_ASSERT_EQUAL_INT(actual->tag.type,expected_type);
  TEST_ASSERT_EQUAL_INT(actual->tag.number,expected_tag_number);
}

static void assert_der_element(const der_element_t *actual,class_t expected_class,
    type_t expected_type,tag_number_t expected_tag_number,
    size_t expected_value_len, size_t expected_header_len,
    const uint8_t *expected_start_ptr)
{
  assert_der_element_tag(actual,expected_class,expected_type,expected_tag_number);
  TEST_ASSERT_EQUAL_INT(actual->value_len,expected_value_len);
  TEST_ASSERT_EQUAL_INT(actual->header_len,expected_header_len);
  TEST_ASSERT_EQUAL_INT(actual->encoded_size,expected_value_len+expected_header_len);
  TEST_ASSERT_EQUAL_PTR(actual->start,expected_start_ptr);
  if(expected_value_len!=0)
    TEST_ASSERT_EQUAL_PTR(actual->value,expected_start_ptr+expected_header_len);
}

static void test_der_element_decode_short_len(void)
{
  uint8_t buf[3]={0x02,0x01,0x05};
  der_element_t actual={0};
  decode_der_element_status_t decode_result= der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf);
}

static void test_der_element_decode_long_len(void)
{
  uint8_t buf[265]={0x02,0x82,0x01,0x05};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,INTEGER,261,4,buf);
}

static void test_der_element_decode_long_len_1(void)
{
  uint8_t buf[247]={0x04,0x81,0xF4};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,OCTET_STRING,244,3,buf);
}

static void test_der_element_decode_long_len_2(void)
{
  uint8_t buf[131]={0x04,0x81,0x80};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,OCTET_STRING,128,3,buf);
}

static void test_der_element_decode_long_len_3(void)
{
  uint8_t buf[260]={0x04,0x82,0x01,0x00};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,OCTET_STRING,256,4,buf);
}

static void test_der_element_decode_squence(void)
{
  uint8_t buf[]={0x30,0x03,0x02,0x01,0x05};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,CONSTRUCTED,SEQUENCE,3,2,buf);
}

static void test_der_element_decode_constructed(void)
{
  uint8_t buf[]={0xA0,0x03,0x02,0x01,0x02};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,CONTEXT_SPECIFIC,CONSTRUCTED,0,3,2,buf);
}

static void test_der_element_decode_context_specific_primitive(void)
{
  uint8_t buf[]={0x80,0x01,0x02};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,CONTEXT_SPECIFIC,PRIMITIVE,0,1,2,buf);
}

static void test_der_element_decode_boolean(void)
{
  uint8_t buf[]={0x01,0x01,0xFF};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  assert_der_element(&actual,UNIVERSAL,PRIMITIVE,BOOLEAN,1,2,buf);
}

static void test_der_element_tree_build_tree(void)
{
  uint8_t buf[]={0x30,0x06,0x02,0x01,0x01,0x02,0x01,0x02};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);
  TEST_ASSERT_EQUAL_INT(root->count,2);
  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,6,2,buf);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+2);
  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+5);
}

static void test_der_element_tree_build_nested_sequence(void)
{
  uint8_t buf[]={0x30,0x05,0x30,0x03,0x02,0x01,0x05};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,5,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);

  assert_der_element(&root->children[0]->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,3,2,buf+2);
  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+4);
}

static void test_der_element_tree_build_nested_context_specific(void)
{
  uint8_t buf[]={0x30,0x08,0xA0,0x03,0x02,0x01,0x02,0x02,0x01,0x05};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,8,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,2);
  assert_der_element(&root->children[0]->element,CONTEXT_SPECIFIC,CONSTRUCTED,0,3,2,buf+2);
  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+4);
  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+7);
}

static void test_der_element_tree_build_nested_oid(void)
{
  uint8_t buf[]={0x30,0x04,0x06,0x02,0x2A,0x03};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,4,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,2,2,buf+2);
}

static void test_der_element_tree_build_nested_oid_multi_byte(void)
{
  uint8_t buf[]={0x30,0x05,0x06,0x03,0x2A,0x86,0x48 };
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,5,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,3,2,buf+2);
}

static void test_der_element_tree_build_nested_null_type(void)
{
  uint8_t buf[]={0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B,0x05,0x00 };
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,13,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,2);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,9,2,buf+2);
  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,NULL_VALUE,0,2,buf+13);
}

static void test_der_element_tree_build_nested_multiple_null_types(void)
{
  uint8_t buf[]={0x30,0x0E,0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02,0x05,0x00,0x05,0x00};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,14,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,3);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,8,2,buf+2);
  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,NULL_VALUE,0,2,buf+12);
  assert_der_element(&root->children[2]->element,UNIVERSAL,PRIMITIVE,NULL_VALUE,0,2,buf+14);
}

static void test_der_element_tree_build_optional(void)
{
  uint8_t buf[]={0x30,0x05,0xA0,0x03,0x02,0x01,0x02 };
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,5,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,CONTEXT_SPECIFIC,CONSTRUCTED,0,3,2,buf+2);
  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+4);
}

static void test_der_element_tree_build_explicit(void)
{
  uint8_t buf[]={0xA3,0x0D,0x30,0x0B,0x30,0x09,0x06,0x03,0x55,0x1D,0x13,0x04,0x02,0x30,0x00 };
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,CONTEXT_SPECIFIC,CONSTRUCTED,3,13,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,11,2,buf+2);
  TEST_ASSERT_EQUAL_INT(root->children[0]->count,1);
  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,9,2,buf+4);
  TEST_ASSERT_EQUAL_INT(root->children[0]->children[0]->count,2);
  assert_der_element(&root->children[0]->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,3,2,buf+6);
  assert_der_element(&root->children[0]->children[0]->children[1]->element,UNIVERSAL,PRIMITIVE,OCTET_STRING,2,2,buf+11);
}

static void test_der_element_tree_build_explicit_nested(void)
{
  uint8_t buf[]={ 0xA3,0x05,0x30,0x03,0x02,0x01,0x05 };
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);

  assert_der_element(&root->element,CONTEXT_SPECIFIC,CONSTRUCTED,3,5,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,3,2,buf+2);
  TEST_ASSERT_EQUAL_INT(root->children[0]->count,1);
  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+4);
}

static void test_der_element_tree_build_octet_string(void)
{
  uint8_t buf[]={0x30,0x82,0x01,0x03,0x06,0x0A,0x2B,0x06,0x01,0x04,0x01,0xD6,0x79,0x02,0x04,0x02,0x04,0x81,0xF4,0x04,0x81,0xF1,0x00,0xEF,0x00,0x76,0x00,0x64,0x11,0xC4,0x6C,0xA4,0x12,0xEC,0xA7,0x89,0x1C,0xA2,0x02,0x2E,0x00,0xBC,0xAB,0x4F,0x28,0x07,0xD4,0x1E,0x35,0x27,0xAB,0xEA,0xFE,0xD5,0x03,0xC9,0x7D,0xCD,0xF0,0x00,0x00,0x01,0x9B,0x28,0xB5,0xFA,0x2B,0x00,0x00,0x04,0x03,0x00,0x47,0x30,0x45,0x02,0x20,0x7E,0xAD,0x92,0x14,0xE5,0xE3,0xA9,0x4F,0xD2,0xFF,0xFC,0x3A,0xAC,0xE6,0x57,0x45,0x6F,0xE8,0x35,0x76,0x07,0x01,0x8C,0xE2,0xD8,0xB7,0x5E,0x80,0xD1,0x43,0x59,0xC5,0x02,0x21,0x00,0xF3,0xA4,0x73,0x6B,0xB2,0x59,0x74,0x9E,0xB4,0xEB,0xF2,0x22,0x71,0xE5,0xF2,0x9F,0x15,0x68,0x8F,0x21,0x93,0xF6,0x59,0xFC,0x0A,0xE7,0xA3,0xC2,0xA9,0xC4,0xBF,0x41,0x00,0x75,0x00,0xCB,0x38,0xF7,0x15,0x89,0x7C,0x84,0xA1,0x44,0x5F,0x5B,0xC1,0xDD,0xFB,0xC9,0x6E,0xF2,0x9A,0x59,0xCD,0x47,0x0A,0x69,0x05,0x85,0xB0,0xCB,0x14,0xC3,0x14,0x58,0xE7,0x00,0x00,0x01,0x9B,0x28,0xB5,0xFA,0x4C,0x00,0x00,0x04,0x03,0x00,0x46,0x30,0x44,0x02,0x20,0x7C,0xB5,0x77,0x32,0x6A,0xA9,0xCE,0xE3,0x12,0xD5,0xB0,0x3D,0xE9,0x93,0x01,0x81,0xA9,0x89,0x58,0xF7,0x7C,0xB9,0x11,0x85,0x0D,0xF2,0x69,0xCD,0x39,0xD1,0xA0,0x98,0x02,0x20,0x1A,0x31,0xF3,0xB9,0xB9,0xAA,0x2A,0x30,0x10,0x32,0x0E,0x38,0xE6,0x19,0xB3,0xEE,0x5D,0x1F,0x99,0x8F,0xED,0x2C,0xAE,0xC0,0x5C,0xB9,0xEB,0xFE,0xE5,0xC1,0xC3,0x6A};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);
  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,259,4,buf);
  TEST_ASSERT_EQUAL_INT(root->count,2);

  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,10,2,buf+4);
  TEST_ASSERT_EQUAL_INT(root->children[0]->count,0);

  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,OCTET_STRING,244,3,buf+16);
  TEST_ASSERT_EQUAL_INT(root->children[1]->count,0);
}

static void test_der_element_tree_build_constructed(void)
{
  uint8_t buf[]={0xA0,0x03,0x02,0x01,0x02};
  der_element_t actual={0};
  decode_der_element_status_t decode_result = der_element_decode(buf,ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root =der_element_tree_build(actual);
  assert_der_element(&root->element,CONTEXT_SPECIFIC,CONSTRUCTED,0,3,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,1);
  assert_der_element(&root->children[0]->element,UNIVERSAL,PRIMITIVE,INTEGER,1,2,buf+2);
  TEST_ASSERT_EQUAL_INT(root->children[0]->count,0);
}

static void test_der_element_tree_build_rsa_encryption(void)
{
  uint8_t buf[] = {0x30,0x12,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x01,0x00};

  der_element_t actual = {0};
  decode_der_element_status_t decode_result= der_element_decode(buf, ARRAY_LEN(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_STATUS_OK);
  der_element_node_t *root = der_element_tree_build(actual);

  assert_der_element(&root->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,18,2,buf);
  TEST_ASSERT_EQUAL_INT(root->count,2);

  assert_der_element(&root->children[0]->element,UNIVERSAL,CONSTRUCTED,SEQUENCE,13,2,buf+2);
  TEST_ASSERT_EQUAL_INT(root->children[0]->count,2);

  assert_der_element(&root->children[0]->children[0]->element,UNIVERSAL,PRIMITIVE,OBJECT_IDENTIFIER,9,2,buf+4);
  TEST_ASSERT_EQUAL_INT(root->children[0]->children[0]->count,0);

  assert_der_element(&root->children[0]->children[1]->element,UNIVERSAL,PRIMITIVE,NULL_VALUE,0,2,buf+15);
  TEST_ASSERT_EQUAL_INT(root->children[0]->children[1]->count, 0);

  assert_der_element(&root->children[1]->element,UNIVERSAL,PRIMITIVE,BIT_STRING,1,2,buf+17);
  TEST_ASSERT_EQUAL_INT(root->children[1]->count, 0);
}

static void test_der_element_decode_empty_input(void)
{
  der_element_t actual = {0};
  decode_der_element_status_t decode_result= der_element_decode(NULL, 0,&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_INVALID_ARG);
}

static void test_der_element_decode_nonnull_buffer_zero_size(void)
{
  uint8_t buf[] = { 0x02 };
  der_element_t actual = {0};
  decode_der_element_status_t decode_result= der_element_decode(buf, 0,&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_TRUNCATED);
}

static void test_der_element_decode_null_buffer_positive_size(void)
{
  der_element_t actual = {0};
  decode_der_element_status_t decode_result= der_element_decode(NULL, 1,&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_INVALID_ARG);
}

static void test_der_element_decode_missing_length(void)
{
  uint8_t buf[] = { 0x02 };
  der_element_t actual = {0};
  decode_der_element_status_t decode_result= der_element_decode(buf, sizeof(buf),&actual);
  TEST_ASSERT_EQUAL_INT(decode_result,DECODE_DER_ELEMENT_TRUNCATED);
}

static void test_der_element_decode_length_of_length_too_large(void)
{
  uint8_t buf[] = { 0x04, 0x90 };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_length_of_length_five(void)
{
  uint8_t buf[] = { 0x04, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05 };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_reject_indefinite_length(void)
{
  uint8_t buf[] = { 0x04, 0x80, 0x00, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_long_form_length_128(void)
{
  uint8_t buf[131] = { 0x04, 0x81, 0x80 };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_STATUS_OK, status);
  TEST_ASSERT_EQUAL_UINT32(128, actual.value_len);
  TEST_ASSERT_EQUAL_UINT32(3, actual.header_len);
}

static void test_der_element_decode_long_form_value_truncated(void)
{
  uint8_t buf[130] = { 0x04, 0x81, 0x80 };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_reject_noncanonical_length(void)
{
  uint8_t buf[] = { 0x04, 0x81, 0x03, 0xAA, 0xBB, 0xCC };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_reject_leading_zero_length(void)
{
  uint8_t buf[132] = { 0x04, 0x82, 0x00, 0x80 };
  der_element_t actual;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_short_form_value_truncated(void)
{
  uint8_t buf[] = { 0x04, 0x05, 0xAA };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_long_form_length_truncated(void)
{
  uint8_t buf[] = { 0x04, 0x82, 0x01 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_length_shift_overflow(void)
{
  uint8_t buf[] = { 0x04, 0x84, 0xFF, 0x00, 0x00, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_total_length_overflow(void)
{
  uint8_t buf[] = { 0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_high_tag_number(void)
{
  uint8_t buf[] = {0x9F, 0x81, 0x48, 0x02, 0xAA, 0xBB};
  der_element_t actual = {0};
  decode_der_element_status_t decode_result = der_element_decode(buf, ARRAY_LEN(buf), &actual);
  TEST_ASSERT_EQUAL_INT(DECODE_DER_ELEMENT_STATUS_OK, decode_result);
  TEST_ASSERT_EQUAL_INT(CONTEXT_SPECIFIC, actual.tag.class);
  TEST_ASSERT_EQUAL_INT(PRIMITIVE, actual.tag.type);
  TEST_ASSERT_EQUAL_INT(200, actual.tag.number);
  TEST_ASSERT_EQUAL_INT(4, actual.header_len);
  TEST_ASSERT_EQUAL_INT(2, actual.value_len);
  TEST_ASSERT_EQUAL_PTR((buf + 4), actual.value);
  TEST_ASSERT_EQUAL_PTR(buf, actual.start);
}

static void test_der_element_decode_high_tag_number_truncated(void)
{
  uint8_t buf[] = { 0x1F, 0x81 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_high_tag_number_256(void)
{
  uint8_t buf[] = { 0x1F, 0x82, 0x00, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_STATUS_OK, status);
  TEST_ASSERT_EQUAL(256, tlv.tag.number);
}

static void test_der_element_decode_reject_noncanonical_high_tag_number(void)
{
  uint8_t buf[] = { 0x1F, 0x1E, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_reject_leading_zero_tag_group(void)
{
  uint8_t buf[] = { 0x1F, 0x80, 0x1F, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_high_tag_long_form_length(void)
{
  uint8_t buf[132] = { 0x1F, 0x1F, 0x81, 0x80 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_STATUS_OK, status);
  TEST_ASSERT_EQUAL(31, tlv.tag.number);
  TEST_ASSERT_EQUAL(128, tlv.value_len);
  TEST_ASSERT_EQUAL(4, tlv.header_len);
  TEST_ASSERT_EQUAL_PTR(buf + 4, tlv.value);
}

static void test_der_element_decode_high_tag_empty_value_header_len(void)
{
  uint8_t buf[] = { 0x1F, 0x1F, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_STATUS_OK, status);
  TEST_ASSERT_EQUAL(31, tlv.tag.number);
  TEST_ASSERT_EQUAL(0, tlv.value_len);
  TEST_ASSERT_EQUAL(3, tlv.header_len);
  TEST_ASSERT_NULL(tlv.value);
}

static void test_der_element_decode_high_tag_long_form_length_header_truncated(void)
{
  uint8_t buf[] = { 0x1F, 0x1F, 0x84 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_high_tag_number_overflow(void)
{
  uint8_t buf[] = { 0x1F, 0x90, 0x80, 0x80, 0x80, 0x00, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_high_tag_number_overflow_to_31(void)
{
  uint8_t buf[] = { 0x1F, 0x90, 0x80, 0x80, 0x80, 0x1F, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_high_tag_number_overflow_to_128(void)
{
  uint8_t buf[] = { 0x1F, 0x90, 0x80, 0x80, 0x81, 0x00, 0x00 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_high_tag_long_form_value_truncated(void)
{
  uint8_t buf[131] = { 0x1F, 0x1F, 0x81, 0x80 };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_element_decode_length_of_length_five_truncated(void)
{
  uint8_t buf[] = { 0x04, 0x85, 0xFF,0xFF,0xFF,0xFF,0xFF };
  der_element_t tlv = {0};
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_output_unchanged_on_failure(void)
{
  uint8_t buf[] = { 0x04, 0x02, 0xAA };
  der_element_t actual;
  der_element_t before;
  memset(&actual, 0xA5, sizeof(actual));
  memcpy(&before, &actual, sizeof(actual));
  decode_der_element_status_t status =der_element_decode(buf, sizeof(buf), &actual);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
  TEST_ASSERT_EQUAL_MEMORY(&before, &actual, sizeof(actual));
}

static void test_der_element_decode_reject_length_of_length_127(void)
{
  uint8_t buf[] = {0x04, 0xFF};
  der_element_t tlv;
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_element_decode_reject_nonminimal_length_octets(void)
{
  uint8_t buf[132] = { 0x04, 0x82, 0x00, 0x80 };
  der_element_t tlv;
  memset(buf + 4, 0xAA, 128);
  decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &tlv);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

static void test_der_decode_element_truncated_long_form_length(void)
{
  uint8_t buf[] = { 0x04, 0x84, 0x00 };
  der_element_t element; decode_der_element_status_t status = der_element_decode(buf, sizeof(buf), &element);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_TRUNCATED, status);
}

static void test_der_decode_element_rejects_indefinite_length(void)
{
  uint8_t buf[] = { 0x04, 0x80 };
  der_element_t element;
  decode_der_element_status_t status =der_element_decode(buf, sizeof(buf), &element);
  TEST_ASSERT_EQUAL(DECODE_DER_ELEMENT_INVALID_ENCODING, status);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_der_element_decode_short_len);
  RUN_TEST(test_der_element_decode_long_len);
  RUN_TEST(test_der_element_decode_squence);
  RUN_TEST(test_der_element_decode_constructed);
  RUN_TEST(test_der_element_tree_build_tree);
  RUN_TEST(test_der_element_tree_build_nested_sequence);
  RUN_TEST(test_der_element_tree_build_nested_context_specific);
  RUN_TEST(test_der_element_tree_build_nested_oid);
  RUN_TEST(test_der_element_tree_build_nested_oid_multi_byte);
  RUN_TEST(test_der_element_tree_build_nested_null_type);
  RUN_TEST(test_der_element_tree_build_optional);
  RUN_TEST(test_der_element_tree_build_explicit);
  RUN_TEST(test_der_element_tree_build_explicit_nested);
  RUN_TEST(test_der_element_decode_boolean);
  RUN_TEST(test_der_element_tree_build_octet_string);
  RUN_TEST(test_der_element_decode_long_len_1);
  RUN_TEST(test_der_element_decode_long_len_2);
  RUN_TEST(test_der_element_decode_long_len_3);
  RUN_TEST(test_der_element_tree_build_nested_multiple_null_types);
  RUN_TEST(test_der_element_tree_build_constructed);
  RUN_TEST(test_der_element_decode_context_specific_primitive);
  RUN_TEST(test_der_element_tree_build_rsa_encryption);
  RUN_TEST(test_der_element_decode_empty_input);
  RUN_TEST(test_der_element_decode_nonnull_buffer_zero_size);
  RUN_TEST(test_der_element_decode_null_buffer_positive_size);
  RUN_TEST(test_der_element_decode_missing_length);
  RUN_TEST(test_der_element_decode_length_of_length_too_large);
  RUN_TEST(test_der_element_decode_length_of_length_five);
  RUN_TEST(test_der_element_decode_long_form_length_128);
  RUN_TEST(test_der_element_decode_long_form_value_truncated);
  RUN_TEST(test_der_element_decode_reject_noncanonical_length);
  RUN_TEST(test_der_element_decode_reject_leading_zero_length);
  RUN_TEST(test_der_element_decode_short_form_value_truncated);
  RUN_TEST(test_der_element_decode_long_form_length_truncated);
  RUN_TEST(test_der_element_decode_length_shift_overflow);
  RUN_TEST(test_der_element_decode_total_length_overflow);
  RUN_TEST(test_der_element_decode_high_tag_number);
  RUN_TEST(test_der_element_decode_high_tag_number_truncated);
  RUN_TEST(test_der_element_decode_high_tag_number_256);
  RUN_TEST(test_der_element_decode_reject_noncanonical_high_tag_number);
  RUN_TEST(test_der_element_decode_reject_leading_zero_tag_group);
  RUN_TEST(test_der_element_decode_high_tag_long_form_length);
  RUN_TEST(test_der_element_decode_high_tag_empty_value_header_len);
  RUN_TEST(test_der_element_decode_high_tag_long_form_length_header_truncated);
  RUN_TEST(test_der_element_decode_reject_indefinite_length);
  RUN_TEST(test_der_element_decode_high_tag_number_overflow);
  RUN_TEST(test_der_element_decode_high_tag_number_overflow_to_31);
  RUN_TEST(test_der_element_decode_high_tag_number_overflow_to_128);
  RUN_TEST(test_der_element_decode_high_tag_long_form_value_truncated);
  RUN_TEST(test_der_element_decode_length_of_length_five_truncated);
  RUN_TEST(test_der_element_decode_output_unchanged_on_failure);
  RUN_TEST(test_der_element_decode_reject_length_of_length_127);
  RUN_TEST(test_der_element_decode_reject_nonminimal_length_octets);
  RUN_TEST(test_der_decode_element_truncated_long_form_length);
  RUN_TEST(test_der_decode_element_rejects_indefinite_length);
  return UNITY_END();
}
