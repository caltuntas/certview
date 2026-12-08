#include "der.h"
#include "test-framework/unity.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ARRAY_LEN(arr) (sizeof(arr) / sizeof(arr[0]))
#define MAX_TEST_BUFFER_SIZE 512

#define DER_ELEMENT_INIT(class_val, type_val, number_val, value_length,        \
                         header_length)                                        \
  .tag =                                                                       \
      {                                                                        \
          .class = class_val,                                                  \
          .type = type_val,                                                    \
          .number = number_val,                                                \
      },                                                                       \
  .value_len = value_length, .header_len = header_length

#define DER_ELEMENT(class_val, type_val, number_val, value_length,             \
                    header_length)                                             \
  (&(der_element_t){                                                           \
      DER_ELEMENT_INIT(class_val, type_val, number_val, value_length,          \
                       header_length),                                         \
  })

#define DER_INTEGER(value_length, header_length)                               \
  DER_ELEMENT(UNIVERSAL, PRIMITIVE, INTEGER, value_length, header_length)
#define DER_BOOLEAN(value_length, header_length)                               \
  DER_ELEMENT(UNIVERSAL, PRIMITIVE, BOOLEAN, value_length, header_length)
#define DER_OCTET_STRING(value_length, header_length)                          \
  DER_ELEMENT(UNIVERSAL, PRIMITIVE, OCTET_STRING, value_length, header_length)
#define DER_CONTEXT_SPECIFIC(tag, value_length, header_length)                 \
  DER_ELEMENT(CONTEXT_SPECIFIC, PRIMITIVE, tag, value_length, header_length)
#define DER_OBJECT_IDENTIFIER(value_length, header_length)                     \
  DER_ELEMENT(UNIVERSAL, PRIMITIVE, OBJECT_IDENTIFIER, value_length,           \
              header_length)
#define DER_NULL(value_length, header_length)                                  \
  DER_ELEMENT(UNIVERSAL, PRIMITIVE, NULL_VALUE, value_length, header_length)

#define DER_CONSTRUCTED(class_val, number_val, value_length, header_length,    \
                        ...)                                                   \
  (&(der_element_t){                                                           \
      DER_ELEMENT_INIT(class_val, CONSTRUCTED, number_val, value_length,       \
                       header_length),                                         \
      .children = (der_element_t *[]){__VA_ARGS__},                            \
      .count = ARRAY_LEN(((der_element_t *[]){__VA_ARGS__})),                  \
  })

#define DER_SEQUENCE(value_length, header_length, ...)                         \
  DER_CONSTRUCTED(UNIVERSAL, SEQUENCE, value_length, header_length, __VA_ARGS__)

void setUp(void) {}

void tearDown(void) {}

static void assert_der_element_node_expected(const der_element_t *actual,
                                             const der_element_t *expected) {
  TEST_ASSERT_EQUAL_INT(actual->tag.class, expected->tag.class);
  TEST_ASSERT_EQUAL_INT(actual->tag.type, expected->tag.type);
  TEST_ASSERT_EQUAL_INT(actual->tag.number, expected->tag.number);
  TEST_ASSERT_EQUAL_INT(actual->value_len, expected->value_len);
  TEST_ASSERT_EQUAL_INT(actual->header_len, expected->header_len);
  TEST_ASSERT_EQUAL_INT(actual->encoded_size,
                        expected->value_len + expected->header_len);
  TEST_ASSERT_EQUAL_INT(actual->count, expected->count);
  for (size_t i = 0; i < actual->count; i++) {
    if (expected->children != NULL) {
      der_element_t *actual_child_node = actual->children[i];
      der_element_t *expected_child_node = expected->children[i];
      assert_der_element_node_expected(actual_child_node, expected_child_node);
    }
  }
}

static void test_der_element_decode_success_cases(void) {
  typedef struct {
    uint8_t buffer[MAX_TEST_BUFFER_SIZE];
    size_t buffer_len;
    der_decode_status_t expected_status;
    der_element_t *expected;
  } test_case_element_decode;

  test_case_element_decode cases[] = {
      {
          // 0
          .buffer = {0x01, 0x01, 0xFF},
          .buffer_len = 3,
          .expected = DER_BOOLEAN(1, 2),
      },
      {
          // 1
          .buffer = {0x80, 0x01, 0x02},
          .buffer_len = 3,
          .expected = DER_CONTEXT_SPECIFIC(0, 1, 2),
      },
      {
          // 2
          .buffer = {0xA0, 0x03, 0x02, 0x01, 0x02},
          .buffer_len = 5,
          .expected =
              DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
      },
      {
          // 3
          .buffer = {0x30, 0x03, 0x02, 0x01, 0x05},
          .buffer_len = 5,
          .expected = DER_SEQUENCE(3, 2, DER_INTEGER(1, 2)),
      },
      {
          // 4
          .buffer = {0x04, 0x82, 0x01, 0x00},
          .buffer_len = 260,
          .expected = DER_OCTET_STRING(256, 4),
      },
      {
          // 5
          .buffer = {0x04, 0x81, 0x80},
          .buffer_len = 131,
          .expected = DER_OCTET_STRING(128, 3),
      },
      {
          // 6
          .buffer = {0x04, 0x81, 0xF4},
          .buffer_len = 247,
          .expected = DER_OCTET_STRING(244, 3),
      },
      {
          // 7
          .buffer = {0x02, 0x82, 0x01, 0x05},
          .buffer_len = 265,
          .expected = DER_INTEGER(261, 4),
      },
      {
          // 8
          .buffer = {0x02, 0x01, 0x05},
          .buffer_len = 3,
          .expected = DER_INTEGER(1, 2),
      },
      {
          // 9
          .buffer = {0x04, 0x81, 0x80},
          .buffer_len = 131,
          .expected = DER_OCTET_STRING(128, 3),
      },
      {
          // 10
          .buffer = {0x1F, 0x1F, 0x00},
          .buffer_len = 3,
          .expected = DER_ELEMENT(UNIVERSAL, PRIMITIVE, 31, 0, 3),
      },
      {
          // 11
          .buffer = {0x1F, 0x1F, 0x81, 0x80},
          .buffer_len = 132,
          .expected = DER_ELEMENT(UNIVERSAL, PRIMITIVE, 31, 128, 4),
      },
      {
          // 12
          .buffer = {0x1F, 0x82, 0x00, 0x00},
          .buffer_len = 4,
          .expected = DER_ELEMENT(UNIVERSAL, PRIMITIVE, 256, 0, 4),
      },
      {
          // 13
          .buffer = {0x9F, 0x81, 0x48, 0x02, 0xAA, 0xBB},
          .buffer_len = 6,
          .expected = DER_CONTEXT_SPECIFIC(200, 2, 4),
      },
      {
          // 14
          .buffer = {0x04, 0x80},
          .buffer_len = 2,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 15
          .buffer = {0x04, 0x84, 0x00},
          .buffer_len = 3,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 16
          .buffer = {0x04, 0xFF},
          .buffer_len = 2,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 17
          .buffer = {0x04, 0x85, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 18
          .buffer = {0x02},
          .buffer_len = 0,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 19
          .buffer = {0x02},
          .buffer_len = 1,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 20
          .buffer = {0x04, 0x90},
          .buffer_len = 2,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 21
          .buffer = {0x04, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 22
          .buffer = {0x04, 0x80, 0x00, 0x00},
          .buffer_len = 4,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 23
          .buffer = {0x04, 0x81, 0x80},
          .buffer_len = 130,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 24
          .buffer = {0x04, 0x81, 0x03, 0xAA, 0xBB, 0xCC},
          .buffer_len = 6,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 25
          .buffer = {0x04, 0x82, 0x00, 0x80},
          .buffer_len = 132,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 26
          .buffer = {0x04, 0x05, 0xAA},
          .buffer_len = 3,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 27
          .buffer = {0x04, 0x82, 0x01},
          .buffer_len = 3,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 28
          .buffer = {0x04, 0x84, 0xFF, 0x00, 0x00, 0x00},
          .buffer_len = 6,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 29
          .buffer = {0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF},
          .buffer_len = 6,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 30
          .buffer = {0x1F, 0x81},
          .buffer_len = 2,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 31
          .buffer = {0x1F, 0x1E, 0x00},
          .buffer_len = 3,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 32
          .buffer = {0x1F, 0x80, 0x1F, 0x00},
          .buffer_len = 4,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 33
          .buffer = {0x1F, 0x1F, 0x84},
          .buffer_len = 3,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 34
          .buffer = {0x1F, 0x90, 0x80, 0x80, 0x80, 0x00, 0x00},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 35
          .buffer = {0x1F, 0x90, 0x80, 0x80, 0x80, 0x1F, 0x00},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 36
          .buffer = {0x1F, 0x90, 0x80, 0x80, 0x81, 0x00, 0x00},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 37
          .buffer = {0x1F, 0x1F, 0x81, 0x80},
          .buffer_len = 131,
          .expected_status = DER_DECODE_TRUNCATED,
      },
      {
          // 38
          .buffer = {0x04, 0x82, 0x00, 0x80, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                     0xAA, 0xAA, 0xAA, 0xAA},
          .buffer_len = 132,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 39
          .buffer = {0x02, 0x01, 0x05, 0x02, 0x01, 0x06},
          .buffer_len = 6,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 40
          .buffer = {0x02, 0x01, 0x05, 0xFF},
          .buffer_len = 4,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // 41
          .buffer = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02},
          .buffer_len = 8,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(6, 2, DER_INTEGER(1, 2), DER_INTEGER(1, 2)),
      },
      {
          // 42
          .buffer = {0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x05},
          .buffer_len = 7,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(5, 2, DER_SEQUENCE(3, 2, DER_INTEGER(1, 2))),
      },
      {
          // 43
          .buffer = {0x30, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
                     0x05},
          .buffer_len = 10,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(
              8, 2,
              DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
              DER_INTEGER(1, 2)),
      },
      {
          // 44
          .buffer = {0x30, 0x04, 0x06, 0x02, 0x2A, 0x03},
          .buffer_len = 6,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(4, 2, DER_OBJECT_IDENTIFIER(2, 2)),
      },
      {
          // 45
          .buffer = {0x30, 0x05, 0x06, 0x03, 0x2A, 0x86, 0x48},
          .buffer_len = 7,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(5, 2, DER_OBJECT_IDENTIFIER(3, 2)),
      },
      {
          // 46
          .buffer = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                     0x01, 0x01, 0x0B, 0x05, 0x00},
          .buffer_len = 15,
          .expected_status = DER_DECODE_OK,
          .expected =
              DER_SEQUENCE(13, 2, DER_OBJECT_IDENTIFIER(9, 2), DER_NULL(0, 2)),
      },
      {
          // 47
          .buffer = {0x30, 0x0E, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
                     0x03, 0x02, 0x05, 0x00, 0x05, 0x00},
          .buffer_len = 16,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(14, 2, DER_OBJECT_IDENTIFIER(8, 2),
                                   DER_NULL(0, 2), DER_NULL(0, 2)),
      },
      {
          // 48
          .buffer = {0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x02},
          .buffer_len = 7,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(
              5, 2,
              DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2))),
      },
      {
          // 49
          .buffer = {0xA3, 0x0D, 0x30, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1D,
                     0x13, 0x04, 0x02, 0x30, 0x00},
          .buffer_len = 15,
          .expected_status = DER_DECODE_OK,
          .expected = DER_CONSTRUCTED(
              CONTEXT_SPECIFIC, 3, 13, 2,
              DER_SEQUENCE(11, 2,
                           DER_SEQUENCE(9, 2, DER_OBJECT_IDENTIFIER(3, 2),
                                        DER_OCTET_STRING(2, 2)))),
      },
      {
          // 50
          .buffer = {0xA3, 0x05, 0x30, 0x03, 0x02, 0x01, 0x05},
          .buffer_len = 7,
          .expected_status = DER_DECODE_OK,
          .expected = DER_CONSTRUCTED(CONTEXT_SPECIFIC, 3, 5, 2,
                                      DER_SEQUENCE(3, 2, DER_INTEGER(1, 2))),
      },
      {
          // 51
          .buffer =
              {0x30, 0x82, 0x01, 0x03, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01,
               0xD6, 0x79, 0x02, 0x04, 0x02, 0x04, 0x81, 0xF4, 0x04, 0x81, 0xF1,
               0x00, 0xEF, 0x00, 0x76, 0x00, 0x64, 0x11, 0xC4, 0x6C, 0xA4, 0x12,
               0xEC, 0xA7, 0x89, 0x1C, 0xA2, 0x02, 0x2E, 0x00, 0xBC, 0xAB, 0x4F,
               0x28, 0x07, 0xD4, 0x1E, 0x35, 0x27, 0xAB, 0xEA, 0xFE, 0xD5, 0x03,
               0xC9, 0x7D, 0xCD, 0xF0, 0x00, 0x00, 0x01, 0x9B, 0x28, 0xB5, 0xFA,
               0x2B, 0x00, 0x00, 0x04, 0x03, 0x00, 0x47, 0x30, 0x45, 0x02, 0x20,
               0x7E, 0xAD, 0x92, 0x14, 0xE5, 0xE3, 0xA9, 0x4F, 0xD2, 0xFF, 0xFC,
               0x3A, 0xAC, 0xE6, 0x57, 0x45, 0x6F, 0xE8, 0x35, 0x76, 0x07, 0x01,
               0x8C, 0xE2, 0xD8, 0xB7, 0x5E, 0x80, 0xD1, 0x43, 0x59, 0xC5, 0x02,
               0x21, 0x00, 0xF3, 0xA4, 0x73, 0x6B, 0xB2, 0x59, 0x74, 0x9E, 0xB4,
               0xEB, 0xF2, 0x22, 0x71, 0xE5, 0xF2, 0x9F, 0x15, 0x68, 0x8F, 0x21,
               0x93, 0xF6, 0x59, 0xFC, 0x0A, 0xE7, 0xA3, 0xC2, 0xA9, 0xC4, 0xBF,
               0x41, 0x00, 0x75, 0x00, 0xCB, 0x38, 0xF7, 0x15, 0x89, 0x7C, 0x84,
               0xA1, 0x44, 0x5F, 0x5B, 0xC1, 0xDD, 0xFB, 0xC9, 0x6E, 0xF2, 0x9A,
               0x59, 0xCD, 0x47, 0x0A, 0x69, 0x05, 0x85, 0xB0, 0xCB, 0x14, 0xC3,
               0x14, 0x58, 0xE7, 0x00, 0x00, 0x01, 0x9B, 0x28, 0xB5, 0xFA, 0x4C,
               0x00, 0x00, 0x04, 0x03, 0x00, 0x46, 0x30, 0x44, 0x02, 0x20, 0x7C,
               0xB5, 0x77, 0x32, 0x6A, 0xA9, 0xCE, 0xE3, 0x12, 0xD5, 0xB0, 0x3D,
               0xE9, 0x93, 0x01, 0x81, 0xA9, 0x89, 0x58, 0xF7, 0x7C, 0xB9, 0x11,
               0x85, 0x0D, 0xF2, 0x69, 0xCD, 0x39, 0xD1, 0xA0, 0x98, 0x02, 0x20,
               0x1A, 0x31, 0xF3, 0xB9, 0xB9, 0xAA, 0x2A, 0x30, 0x10, 0x32, 0x0E,
               0x38, 0xE6, 0x19, 0xB3, 0xEE, 0x5D, 0x1F, 0x99, 0x8F, 0xED, 0x2C,
               0xAE, 0xC0, 0x5C, 0xB9, 0xEB, 0xFE, 0xE5, 0xC1, 0xC3, 0x6A},
          .buffer_len = 263,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(259, 4, DER_OBJECT_IDENTIFIER(10, 2),
                                   DER_OCTET_STRING(244, 3)),
      },
      {
          // 52
          .buffer = {0xA0, 0x03, 0x02, 0x01, 0x02},
          .buffer_len = 5,
          .expected_status = DER_DECODE_OK,
          .expected =
              DER_CONSTRUCTED(CONTEXT_SPECIFIC, 0, 3, 2, DER_INTEGER(1, 2)),
      },
      {
          // 53
          .buffer = {0x30, 0x12, 0x30, 0x0D, 0x06, 0x09, 0x2A,
                     0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
                     0x01, 0x05, 0x00, 0x03, 0x01, 0x00},
          .buffer_len = 20,
          .expected_status = DER_DECODE_OK,
          .expected = DER_SEQUENCE(
              18, 2,
              DER_SEQUENCE(13, 2, DER_OBJECT_IDENTIFIER(9, 2), DER_NULL(0, 2)),
              DER_ELEMENT(UNIVERSAL, PRIMITIVE, BIT_STRING, 1, 2)),
      },
      {
          // 54
          .buffer = {0x30, 0x08, 0xA0, 0x03, 0x05, 0x01, 0xFF, 0x02, 0x01,
                     0x01},
          .buffer_len = 10,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
      {
          // Constructed NULL (bit 5 set)
          .buffer = {0x30, 0x05, 0x25, 0x00, 0x02, 0x01, 0x01},
          .buffer_len = 7,
          .expected_status = DER_DECODE_INVALID_ENCODING,
      },
  };
  for (size_t i = 0; i < ARRAY_LEN(cases); i++) {
    der_element_t *root = NULL;
    der_decode_status_t result =
        der_element_decode(cases[i].buffer, cases[i].buffer_len, &root);
    printf("case=%zu\n", i);
    TEST_ASSERT_EQUAL_INT(cases[i].expected_status, result);
    if (result == DER_DECODE_OK) {
      assert_der_element_node_expected(root, cases[i].expected);
    } else {
      TEST_ASSERT_NULL(root);
    }
    der_element_destroy(root);
  }
}

static void test_der_element_decode_empty_input(void) {
  der_element_t *root = NULL;
  der_decode_status_t decode_result = der_element_decode(NULL, 0, &root);
  TEST_ASSERT_EQUAL_INT(decode_result, DER_DECODE_INVALID_ARG);
}

static void test_der_element_decode_null_buffer_positive_size(void) {
  der_element_t *root = NULL;
  der_decode_status_t decode_result = der_element_decode(NULL, 1, &root);
  TEST_ASSERT_EQUAL_INT(decode_result, DER_DECODE_INVALID_ARG);
}

static void test_der_element_decode_output_unchanged_on_failure(void) {
  uint8_t buf[] = {0x04, 0x02, 0xAA};
  der_element_t actual;
  der_element_t before;
  memset(&actual, 0xA5, sizeof(actual));
  memcpy(&before, &actual, sizeof(actual));
  der_element_t *root = NULL;
  der_decode_status_t decode_result =
      der_element_decode(buf, ARRAY_LEN(buf), &root);
  TEST_ASSERT_EQUAL(DER_DECODE_TRUNCATED, decode_result);
  TEST_ASSERT_EQUAL_MEMORY(&before, &actual, sizeof(actual));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_der_element_decode_success_cases);
  RUN_TEST(test_der_element_decode_empty_input);
  RUN_TEST(test_der_element_decode_null_buffer_positive_size);
  RUN_TEST(test_der_element_decode_output_unchanged_on_failure);
  return UNITY_END();
}
