#ifndef DER_TEST_H
#define DER_TEST_H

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

#define DER_SET(value_length, header_length, ...)                         \
  DER_CONSTRUCTED(UNIVERSAL, SET, value_length, header_length, __VA_ARGS__)

#endif
