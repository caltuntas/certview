#ifndef ASN1_H
#define ASN1_H
#include "bigint.h"
#include "der.h"
#include "oid.h"
#include <stdbool.h>

typedef enum tagging_method_t { NONE, EXPLICIT, IMPLICIT } tagging_method_t;

typedef struct {
  uint8_t unused_bits;
  uint8_t *data;
  size_t length;
  size_t bit_length;
} bit_string_t;

typedef struct {
  uint8_t *data;
  size_t length;
} octet_string_t;

typedef struct {
  uint8_t *data;
  size_t length;
} ia5_string_t;

typedef enum asn1_type_t {
  ASN1_BOOLEAN = 1,
  ASN1_INTEGER = 2,
  ASN1_BIT_STRING = 3,
  ASN1_OCTET_STRING = 4,
  ASN1_NULL_VALUE = 5,
  ASN1_OBJECT_IDENTIFIER = 6,
  ASN1_UTF8String = 12,
  ASN1_SEQUENCE = 16,
  ASN1_SET = 17,
  ASN1_PrintableString = 19,
  ASN1_IA5String = 22,
  ASN1_UTCTime = 23,
  ASN1_GeneralizedTime = 24,
  ASN1_REFERENCE_TYPE = 777,
  ASN1_ANY = 888,
  ASN1_CHOICE = 999,
  ASN1_SEQUENCE_OF,
  ASN1_SET_OF,
} asn1_type_t;

typedef struct asn1_type_context_t {
  tagging_method_t tagging_method;
  bool has_default;
  int tag_number;
  bool required;
} asn1_type_context_t;

typedef struct asn1_type_definition_t {
  char *name;
  asn1_type_t value_type;
  struct asn1_type_definition_t *parent;
  struct asn1_type_definition_t *reference;
  struct asn1_type_definition_t **children;
  size_t count;
	asn1_type_context_t context;
} asn1_type_definition_t;

typedef struct asn1_value_t {
  asn1_type_definition_t *field;
  der_element_t *tlv;
  size_t count;
  struct asn1_value_t *parent;
  struct asn1_value_t **children;
  bool decoded;
  union {
    bigint_t *bigint;
    oid_t *oid;
    bit_string_t *bitstring;
    octet_string_t *octetstring;
    ia5_string_t *ia5string;
  } value;
} asn1_value_t;

typedef void(decoder_func_t)(asn1_value_t *);
typedef struct {
  int field_value_type;
  decoder_func_t *decoder_func;
} decoder_t;

void print_field(asn1_type_definition_t *field, int indent);
void print_field_value(asn1_value_t *value, int indent);
void add_field(asn1_type_definition_t *parent, asn1_type_definition_t *child);
bool validate_der(asn1_type_definition_t *parent, der_element_t *tlv,asn1_type_context_t ctx);
bool bind_schema(asn1_type_definition_t *parent,asn1_type_context_t ctx, der_element_t *tlv,
                     asn1_value_t **out);
asn1_type_definition_t *create_x509_definition();
void print_debug(bool valid, const uint8_t *data, size_t data_len,
                 der_element_t *node, asn1_type_definition_t *field,
                 asn1_value_t *value);
void decode(asn1_value_t *value, decoder_t *decoder);
bit_string_t *bit_string_create(const uint8_t *buf, size_t len);
char *bit_string_to_str(bit_string_t *bitstring);
char *octet_string_to_str(octet_string_t *octetstring);
char *ia5_string_to_str(ia5_string_t *ia5string);
asn1_value_t *find_child_value(asn1_value_t *parent, char *child_name);
void asn1_value_add_child(asn1_value_t *parent, asn1_value_t *child);
bool validate_tag(const asn1_type_definition_t  *type_def, const der_element_t *der_element, asn1_type_context_t ctx);

#endif
