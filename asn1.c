#include "asn1.h"
#include "bigint.h"
#include "der_view.h"
#include "oid.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bit_string_t *bit_string_create(const uint8_t *buf, size_t len) {
  bit_string_t *bitstr = malloc(sizeof(*bitstr));
  bitstr->data = calloc(len, sizeof(uint8_t));
  memcpy(bitstr->data, buf, len);
  bitstr->length = len;
  bitstr->unused_bits = buf[0];
  bitstr->bit_length = 8 * sizeof(uint8_t) * (len - 1) - bitstr->unused_bits;
  return bitstr;
}

octet_string_t *octet_string_create(const uint8_t *buf, size_t len) {
  octet_string_t *os = malloc(sizeof(*os));
  os->data = calloc(len, sizeof(uint8_t));
  memcpy(os->data, buf, len);
  os->length = len;
  return os;
}

ia5_string_t *ia5_string_create(const uint8_t *buf, size_t len) {
  ia5_string_t *ia5 = malloc(sizeof(*ia5));
  ia5->data = calloc(len, sizeof(uint8_t));
  memcpy(ia5->data, buf, len);
  ia5->length = len;
  return ia5;
}

void add_field(asn1_type_definition_t *parent, asn1_type_definition_t *child) {
  size_t cnt = parent->count;
  parent->children = realloc(
      parent->children, sizeof(asn1_type_definition_t *) * (parent->count + 1));
  parent->children[cnt] = child;
  parent->count += 1;
}

void add_field_value(asn1_value_t *parent, asn1_value_t *child) {
  size_t cnt = parent->count;
  parent->children = realloc(
      parent->children, sizeof(asn1_type_definition_t *) * (parent->count + 1));
  parent->children[cnt] = child;
  parent->count += 1;
  child->parent = parent;
}

asn1_value_t *create_field_value(asn1_type_definition_t *f, der_element_t *t) {
  asn1_value_t *child = calloc(1, sizeof(asn1_value_t));
  if (f->parent && f->parent->value_type == ASN1_REFERENCE_TYPE)
    child->field = f->parent;
  else
    child->field = f;
  child->tlv = t;
  return child;
}

asn1_type_definition_t *field_find_child_by_name(asn1_type_definition_t *parent,
                                                 char *child_name) {
  for (int i = 0; i < parent->count; i++) {
    asn1_type_definition_t *child = parent->children[i];
    if (strcmp(child->name, child_name) == 0)
      return child;
  }
  return NULL;
}

asn1_value_t *find_child_value(asn1_value_t *parent, char *child_name) {
  for (int i = 0; i < parent->count; i++) {
    asn1_value_t *child = parent->children[i];
    if (strcmp(child->field->name, child_name) == 0)
      return child;
  }
  return NULL;
}

// TODO:while recursively validating and mapping fields, this function is called
// multiple time but who should call it is inconsistent, private types or
// constructed types , ownership check
void create_add_field_value(asn1_value_t *parent, asn1_type_definition_t *f,
                            der_element_t *t) {
  if (f->value_type != ASN1_REFERENCE_TYPE) {
    asn1_value_t *cv = create_field_value(f, t);
    add_field_value(parent, cv);
  }
}

void print_field(asn1_type_definition_t *field, int indent) {
  const char *tag_number_str = tag_number_t_toString(field->value_type);
  char type_name[40] = {0};
  if (field->value_type == ASN1_REFERENCE_TYPE)
    sprintf(type_name, "%s", field->children[0]->name);
  else
    sprintf(type_name, "%s", tag_number_str);
  char str[100] = {0};
  if (field->tagging_method == EXPLICIT)
    sprintf(str, "[%d] EXPLICIT %s", field->tag_number, type_name);
  else if (field->tagging_method == IMPLICIT)
    sprintf(str, "[%d] IMPLICIT %s", field->tag_number, type_name);
  else
    sprintf(str, "%s", type_name);

  if (field->value_type == ASN1_SEQUENCE_OF || field->value_type ==
                                                  ASN1_SET_OF) {
    strcat(str, " OF");
  }
  if (field->required == false) {
    strcat(str, " OPTIONAL");
  }

  printf("%*s %s ::= %s ", indent, "", field->name, str);
  if (field->count > 0) {
    printf("{");
  }
  printf("\n");
  for (int i = 0; i < field->count; i++) {
    print_field(field->children[i], indent + 2);
  }
  if (field->count > 0) {
    printf("%*s }\n", indent, "");
  }
}

void print_field_value(asn1_value_t *value, int indent) {
  // printf("\n\n");
  const char *tag_number_str = tag_number_t_toString(value->field->value_type);
  char type_name[40] = {0};
  if (value->field->value_type == ASN1_REFERENCE_TYPE)
    sprintf(type_name, "%s", value->field->children[0]->name);
  else
    sprintf(type_name, "%s", tag_number_str);
  char str[40] = {0};
  if (value->field->tagging_method == EXPLICIT) {
    sprintf(str, "[%d] EXPLICIT %s", value->field->tag_number, type_name);
  } else if (value->field->tagging_method == IMPLICIT)
    sprintf(str, "[%d] IMPLICIT %s", value->field->tag_number, type_name);
  else
    sprintf(str, "%s", type_name);

  if (value->field->value_type == ASN1_SEQUENCE_OF ||
      value->field->value_type == ASN1_SET_OF) {
    strcat(str, " OF");
  }
  if (value->field->required == false) {
    strcat(str, " OPTIONAL");
  }

  printf("%*s %s ::= %s ", indent, "", value->field->name, str);

  if (value->field->value_type != ASN1_CHOICE) {
    printf("[");

    if (value->field->value_type == ASN1_ANY && value->tlv) {
      const char *type_str = type_t_toString(value->tlv->tag.type);
      const char *class_str = class_t_toString(value->tlv->tag.class);
      const char *tag_number_str =
          tag_number_t_toString(value->tlv->tag.number);
      printf("%s ", tag_number_str);
    }

    if (value->tlv == NULL) {
      printf("omitted");
    } else if (value->tlv->count <= 0 && value->field->value_type != ASN1_CHOICE) {
      for (int i = 0; i < value->tlv->value_len; i++) {
        printf("%02X,", *(value->tlv->value + i));
      }
    } else if (value->field->value_type != ASN1_CHOICE &&
               value->field->value_type != ASN1_SEQUENCE &&
               value->field->value_type != ASN1_SET && value->tlv &&
               value->tlv->count > 0) {
      der_element_t *node = value->tlv->children[0];
      for (int i = 0; i < node->value_len; i++) {
        printf("%02X,", *(node->value + i));
      }
    } else {
      for (int i = value->tlv->header_len + 2; i > 0; i--) {
        printf("%02X,", *(value->tlv->value - i));
      }
    }
    printf("]");
    if (value->decoded) {
      if (value->field->value_type == OBJECT_IDENTIFIER) {
        char *str = oid_to_str(value->value.oid);
        printf(" - %s", str);
      }
      if (value->field->value_type == BIT_STRING) {
        char *str = bit_string_to_str(value->value.bitstring);
        printf(" - %s", str);
      }
      if (value->field->value_type == INTEGER && value->value.bigint != NULL) {
        char *str = bigint_to_decimal_str(value->value.bigint);
        printf(" - %s", str);
      }
      if (value->field->value_type == OCTET_STRING) {
        char *str = octet_string_to_str(value->value.octetstring);
        printf(" - %s", str);
      }
      if (value->field->value_type == IA5String) {
        char *str = ia5_string_to_str(value->value.ia5string);
        printf(" - %s", str);
      }
    }
  }

  if (value->field->count > 0) {
    printf("{");
  }
  printf("\n");
  for (int i = 0; i < value->count; i++) {
    print_field_value(value->children[i], indent + 2);
  }
  if (value->field->count > 0) {
    printf("%*s }\n", indent, "");
  }
}

asn1_value_t *set_or_add_field_value(asn1_type_definition_t *field,
                                     der_element_t *tlv, asn1_value_t **out) {
  asn1_value_t *parent_value = create_field_value(field, tlv);
  if (*out == NULL) {
    *out = parent_value;
  } else {
    if (parent_value->field->value_type != ASN1_SEQUENCE_OF &&
        parent_value->field->value_type != ASN1_SET_OF)
      add_field_value(*out, parent_value);
  }
  return parent_value;
}

static bool is_simple_type(const asn1_type_definition_t *type_def) {
  return type_def->value_type == ASN1_BOOLEAN ||
         type_def->value_type == ASN1_INTEGER ||
         type_def->value_type == ASN1_BIT_STRING ||
         type_def->value_type == ASN1_OCTET_STRING ||
         type_def->value_type == ASN1_NULL_VALUE ||
         type_def->value_type == ASN1_OBJECT_IDENTIFIER ||
         type_def->value_type == ASN1_UTF8String ||
         type_def->value_type == ASN1_PrintableString ||
         type_def->value_type == ASN1_IA5String ||
         type_def->value_type == ASN1_UTCTime ||
         type_def->value_type == ASN1_GeneralizedTime;
}

static 

static bool is_structured_type(const asn1_type_definition_t *type_def) {
  return type_def->value_type == ASN1_SET ||
         type_def->value_type == ASN1_SEQUENCE ||
         type_def->value_type == ASN1_SET_OF ||
         type_def->value_type == ASN1_SEQUENCE_OF;
}

static tag_number_t get_expected_der_tag_number(const asn1_type_definition_t *type_def){
	switch(type_def->value_type){
		case ASN1_SEQUENCE_OF:return SEQUENCE;
		case ASN1_SET_OF:return SET;
		default:return type_def->value_type;
	}
	return -1;
}

bool validate_tag(const asn1_type_definition_t *type_def,
                  const der_element_t *der_element) {
  if (type_def->tagging_method == NONE) {
    tag_number_t expected_der_tag_num = get_expected_der_tag_number(type_def);
    if (is_simple_type(type_def)) {
      return der_element->tag.type == PRIMITIVE &&
             der_element->tag.class == UNIVERSAL &&
             expected_der_tag_num == der_element->tag.number;
    }
    if (is_structured_type(type_def)) {
      return der_element->tag.type == CONSTRUCTED &&
             der_element->tag.class == UNIVERSAL &&
             expected_der_tag_num == der_element->tag.number;
    }
  } else if (type_def->tagging_method == IMPLICIT) {
    return der_element->tag.type == PRIMITIVE &&
           der_element->tag.class == CONTEXT_SPECIFIC &&
           type_def->tag_number == der_element->tag.number;
  } else if (type_def->tagging_method == EXPLICIT) {
    return der_element->tag.type == CONSTRUCTED &&
           der_element->tag.class == CONTEXT_SPECIFIC &&
           type_def->tag_number == der_element->tag.number;
  }
  return false;
}


// TODO:handle primitive type mapping, example standalone integer,string etc.
bool validate_schema(asn1_type_definition_t *type_def, der_element_t *der_element,
                     asn1_value_t **out) {
  if (type_def->required && der_element == NULL)
    return false;
  else if (type_def->required == false && der_element == NULL)
    return true;

  if (type_def->value_type == ASN1_REFERENCE_TYPE) {
    asn1_type_definition_t *child_type_def= type_def->children[0];
    // TODO:this is a workaround, find a propery model
    if (type_def->tagging_method != NONE) {
      child_type_def->parent = type_def;
      child_type_def->tagging_method = type_def->tagging_method;
      child_type_def->tag_number = type_def->tag_number;
    }
    return validate_schema(child_type_def, der_element, out);
  } else if (type_def->value_type == ASN1_CHOICE) {
    asn1_value_t *parent_value = set_or_add_field_value(type_def, der_element, out);
    for (int i = 0; i < type_def->count; i++) {
      asn1_type_definition_t *option_field = type_def->children[i];
      if (validate_schema(option_field, der_element, &parent_value)) {
        create_add_field_value(parent_value, option_field, der_element);
        return true;
      }
    }
    return false;
  } else if (type_def->value_type == ASN1_ANY) {
    // TODO:duplicated implicit and explicit checks are everywhere
    if (type_def->tagging_method == IMPLICIT || type_def->tagging_method == EXPLICIT) {
      if (type_def->tag_number != der_element->tag.number)
        return false;
    }
  } else {
    tag_t der_tag = der_element->tag;
    if (type_def->value_type != ASN1_SEQUENCE && type_def->value_type != ASN1_SET &&
        type_def->value_type != ASN1_SEQUENCE_OF &&
        type_def->value_type != ASN1_SET_OF) {
      if (type_def->tagging_method == EXPLICIT) {

        if (der_element->count <= 0)
          return false;
        der_element_t *child = der_element->children[0];
        if (child->tag.number != type_def->value_type)
          return false;
        if (type_def->tag_number != der_tag.number)
          return false;

      } else if (type_def->tagging_method == IMPLICIT) {
        if (der_element->count > 0)
          return false;
        if (type_def->tag_number != der_tag.number)
          return false;
      } else {
        if (type_def->value_type != der_tag.number)
          return false;
      }
    } else if (type_def->value_type ==
                   ASN1_SEQUENCE || type_def->value_type ==
                                       ASN1_SET || type_def->value_type ==
                                                      ASN1_SEQUENCE_OF ||
               type_def->value_type == ASN1_SET_OF) {
      // validate outer tag of constructed types
      if (type_def->tagging_method == IMPLICIT) {
        if (type_def->tag_number != der_tag.number)
          return false;
      } else if (type_def->tagging_method == EXPLICIT) {
        if (der_element->count <= 0)
          return false;
        if (type_def->tag_number != der_element->tag.number)
          return false;
        der_element = der_element->children[0];
      } else {
        if (type_def->value_type == ASN1_SEQUENCE_OF) {
          if (der_element->tag.number != ASN1_SEQUENCE)
            return false;
        } else if (type_def->value_type == ASN1_SET_OF) {
          if (der_element->tag.number != ASN1_SET)
            return false;
        } else if (type_def->value_type != der_element->tag.number)
          return false;
      }
      asn1_value_t *parent_value = set_or_add_field_value(type_def, der_element, out);
      if (type_def->value_type == ASN1_SEQUENCE_OF) {
        // SEQUENCE OF
        if (der_element->count <= 0)
          return false;
        if (der_element->tag.number != ASN1_SEQUENCE)
          return false;
        asn1_type_definition_t *item_field = type_def->children[0];
        for (int i = 0; i < der_element->count; i++) {
          der_element_t *item = der_element->children[i];
          if (validate_schema(item_field, item, &parent_value) == false) {
            return false;
          } else {
            // create_add_field_value(parent_value,item_field,item);
          }
        }
      }
      // return true;
      else if (type_def->value_type == ASN1_SEQUENCE) {
        int der_element_index = 0;
        for (int i = 0; i < type_def->count; i++) {
          asn1_type_definition_t *child_type_def = type_def->children[i];
          der_element_t *tn = NULL;
          if (der_element->count > 0 && der_element_index < der_element->count)
            tn = der_element->children[der_element_index];
          int required_count = 0;
          for (int j = i; j < type_def->count; j++) {
            if (type_def->children[j]->required)
              required_count++;
          }
          int values_left = der_element->count - der_element_index;
          bool matches = validate_schema(child_type_def, tn, &parent_value);
          // required field and has no default value
          if (child_type_def->required && child_type_def->has_default == false) {
            if (matches == false)
              return false;
            else {
              der_element_index++;
              create_add_field_value(parent_value, child_type_def, tn);
            }
          } else {
            // optional field or has default value but current der_element does not
            // match
            if (matches == false) {
              create_add_field_value(parent_value, child_type_def, NULL);
              continue;
            } else {
              if (values_left <= required_count) {
                create_add_field_value(parent_value, child_type_def, NULL);
                continue;
              } else {
                der_element_index++;
                create_add_field_value(parent_value, child_type_def, tn);
              }
            }
          }
        }
        if (der_element_index < der_element->count)
          return false;
      }
      // TODO:validate order of elements in later stage
      // TODO:missing mapping
      else if (type_def->value_type == ASN1_SET) {
      } else if (type_def->value_type == ASN1_SET_OF) {
        // SET OF
        if (type_def->required && der_element->count <= 0)
          return false;
        if (der_element->tag.number != ASN1_SET)
          return false;
        asn1_type_definition_t *item_field = type_def->children[0];
        for (int i = 0; i < der_element->count; i++) {
          der_element_t *item = der_element->children[i];
          if (validate_schema(item_field, item, &parent_value) == false)
            return false;
          else {
            // create_add_field_value(parent_value,item_field,&item);
          }
        }
        // return true;
      }
    }
  }

  if (*out == NULL) {
    asn1_value_t *parent_value = create_field_value(type_def, der_element);
    *out = parent_value;
  }
  return true;
}

void print_debug(bool valid, const uint8_t *data, size_t data_len,
                 der_element_t *node, asn1_type_definition_t *field,
                 asn1_value_t *value) {
  if (node == NULL)
    return;
  static int counter = 1;
  printf("#######Case %d############\n", counter++);
  printf("---ASN1 Definition---\n");
  print_field(field, 0);
  printf("\n");
  printf("---Raw Data---\n");
  der_print_hex(data, data_len);
  printf("\n");
  printf("---Parsed Der---\n");
  der_print_element_tree(node);
  if (valid) {
    printf("\n");
    printf("---Mapped Values---\n");
    print_field_value(value, 0);
    printf("\n");
  } else {
    printf("\n");
    printf("---Mapped Values---\n");
    printf("Invalid structure!\n");
  }
  printf("#######################\n");
}

// TODO:handle null tlv values
void decode(asn1_value_t *value, decoder_t *decoder) {
  if (value->count <= 0) {
    if (value->field->value_type == INTEGER) {
      if (value->tlv != NULL) {
        // TODO:check IMPLICIT encoding
        if (value->field->tagging_method == EXPLICIT) {
          der_element_t *tlv = value->tlv->children[0];
          value->value.bigint = create_bigint(tlv->value, tlv->value_len);
        } else {
          value->value.bigint =
              create_bigint(value->tlv->value, value->tlv->value_len);
        }
      } else {
        value->value.bigint = NULL;
      }
      value->decoded = true;
    }
    if (value->field->value_type == OBJECT_IDENTIFIER) {
      value->value.oid = oid_create(value->tlv->value, value->tlv->value_len);
      value->decoded = true;
    }
    if (value->field->value_type == BIT_STRING) {
      value->value.bitstring =
          bit_string_create(value->tlv->value, value->tlv->value_len);
      value->decoded = true;
    }
    if (value->field->value_type == IA5String) {
      value->value.ia5string =
          ia5_string_create(value->tlv->value, value->tlv->value_len);
      value->decoded = true;
    }
    if (value->field->value_type == OCTET_STRING) {
      if (decoder != NULL) {
        decoder->decoder_func(value);
      } else {
        value->value.octetstring =
            octet_string_create(value->tlv->value, value->tlv->value_len);
        value->decoded = true;
      }
    }
    if (value->field->value_type == ASN1_ANY) {
      if (value->tlv != NULL && value->tlv->tag.number == OBJECT_IDENTIFIER) {
        value->value.oid = oid_create(value->tlv->value, value->tlv->value_len);
        value->decoded = true;
      }
    }
  }

  for (int i = 0; i < value->count; i++) {
    asn1_value_t *child_val = value->children[i];
    decode(child_val, decoder);
  }
}

char *byte_to_binary_str(uint8_t byte, size_t unused_bits) {
  char *bits = malloc(8 * sizeof(char));
  return bits;
}

char *bit_string_to_str(bit_string_t *bitstring) {
  char *bits = calloc(bitstring->bit_length + 1, sizeof(char));
  for (int i = 1; i < bitstring->length; i++) {
    uint8_t byte = bitstring->data[i];
    int bit_count = 8;
    if (i == bitstring->length - 1)
      bit_count = bit_count - bitstring->unused_bits;
    int shift_counter = 7;
    for (int j = 0; j < bit_count; j++) {
      int index = j + ((i - 1) * 8);
      bits[index] = '0' + ((byte >> (shift_counter - j)) & 1);
    }
  }
  return bits;
}

char *octet_string_to_str(octet_string_t *octetstring) {
  char *str = calloc(octetstring->length + 1, sizeof(char));
  sprintf(str, "%s", octetstring->data);
  return str;
}

char *ia5_string_to_str(ia5_string_t *ia5string) {
  char *str = calloc(ia5string->length + 1, sizeof(char));
  sprintf(str, "%s", ia5string->data);
  return str;
}
