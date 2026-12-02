#ifndef ASN1_H
#define ASN1_H
#include <stdbool.h>
#include "der.h"
#include "bigint.h"
#include "oid.h"

#define REFERENCE_TYPE 777

typedef enum encoding_type_t {
  NONE,
	EXPLICIT,
	IMPLICIT
} encoding_type_t;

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

typedef struct asn1_type_t {
	char *name;
	char *reference_type;
	int value_type;
	int element_type;
	bool required;
  struct asn1_type_t *parent;
	struct asn1_type_t **children;
	size_t count;
  encoding_type_t encoding_type;
  bool has_default;
  int tag_number;
  int tag_class;
  int pc;
} asn1_type_t;

typedef struct asn1_value_t {
  asn1_type_t *field;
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

typedef void (decoder_func_t)(asn1_value_t*);
typedef struct {
  int field_value_type;
  decoder_func_t *decoder_func;
} decoder_t;

void print_field(asn1_type_t *field,int indent);
void print_field_value(asn1_value_t *value,int indent);
void add_field(asn1_type_t *parent, asn1_type_t *child);
bool validate_schema(asn1_type_t *parent,der_element_t *tlv,asn1_value_t **out);
asn1_type_t* create_x509_definition();
void print_debug(bool valid, const uint8_t *data,size_t data_len,der_element_t *node,asn1_type_t *field, asn1_value_t *value);
void decode(asn1_value_t *value,decoder_t *decoder);
bit_string_t *bit_string_create(const uint8_t *buf,size_t len);
char *bit_string_to_str(bit_string_t *bitstring);
char *octet_string_to_str(octet_string_t *octetstring);
char *ia5_string_to_str(ia5_string_t *ia5string);
asn1_value_t *find_child_value(asn1_value_t *parent,char *child_name);
void add_field_value(asn1_value_t *parent, asn1_value_t *child);

#endif
