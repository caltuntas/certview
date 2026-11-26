#ifndef DER_H
#define DER_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define ENUM_ENTRY(name, value) name = value,
#define ENUM_DECLARE(MACRO_DEFINITION, enum_name)                              \
  typedef enum { MACRO_DEFINITION(ENUM_ENTRY) } enum_name;

#define ENUM_TOSTRING_CASE(name, value)                                        \
  case name:                                                                   \
    return #name;
#define ENUM_DEFINE_TO_STRING(MACRO_DEFINITION, enum_name)                     \
  static inline const char *enum_name##_toString(enum_name value) {            \
    switch (value) {                                                           \
      MACRO_DEFINITION(ENUM_TOSTRING_CASE)                                     \
    default:                                                                   \
      return 0;                                                                \
    }                                                                          \
  }

// https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/
// https://luca.ntop.org/Teaching/Appunti/asn1.html
// https://zytrax.com/tech/survival/asn1.html
#define ENUM_class(_)                                                          \
  _(UNIVERSAL, 0)                                                              \
  _(APPLICATION, 1)                                                            \
  _(CONTEXT_SPECIFIC, 2)                                                       \
  _(PRIVATE, 3)

ENUM_DECLARE(ENUM_class, class_t)
ENUM_DEFINE_TO_STRING(ENUM_class, class_t)

#define ENUM_type(_)                                                           \
  _(PRIMITIVE, 0)                                                              \
  _(CONSTRUCTED, 1)

ENUM_DECLARE(ENUM_type, type_t)
ENUM_DEFINE_TO_STRING(ENUM_type, type_t)

#define ENUM_tag_number(_)                                                     \
  _(BOOLEAN, 1)                                                                \
  _(INTEGER, 2)                                                                \
  _(BIT_STRING, 3)                                                             \
  _(OCTET_STRING, 4)                                                           \
  _(NULL_VALUE, 5)                                                             \
  _(OBJECT_IDENTIFIER, 6)                                                      \
  _(UTF8String, 12)                                                            \
  _(SEQUENCE, 16)                                                              \
  _(SET, 17)                                                                   \
  _(PrintableString, 19)                                                       \
  _(IA5String, 22)                                                             \
  _(UTCTime, 23)                                                               \
  _(GeneralizedTime, 24)                                                       \
  _(ANY, 888)                                                                  \
  _(CHOICE, 999)

ENUM_DECLARE(ENUM_tag_number, tag_number_t)
ENUM_DEFINE_TO_STRING(ENUM_tag_number, tag_number_t)

typedef enum der_decode_status_t {
  DER_DECODE_OK,
  DER_DECODE_INVALID_ARG,
  DER_DECODE_INVALID_ENCODING,
  DER_DECODE_TRUNCATED,
  DER_DECODE_OUT_OF_MEMORY,
} der_decode_status_t;

typedef struct {
  class_t class;
  type_t type;
  tag_number_t number;
  size_t encoded_size;
} tag_t;

typedef struct der_element_t {
  tag_t tag;
  size_t value_len;
  size_t header_len;
  size_t encoded_size;
  const uint8_t *start;
  const uint8_t *value;
  struct der_element_t **children;
  size_t count;
  size_t capacity;
} der_element_t;

der_decode_status_t der_element_decode(const uint8_t *buf, size_t size,
                                       der_element_t **out);
void der_element_destroy(der_element_t *node);

#endif
