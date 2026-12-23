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

void asn1_value_add_child(asn1_value_t *parent, asn1_value_t *child) {
  size_t cnt = parent->count;
  parent->children = realloc(
      parent->children, sizeof(asn1_type_definition_t *) * (parent->count + 1));
  parent->children[cnt] = child;
  parent->count += 1;
  child->parent = parent;
}

static asn1_value_t *asn1_value_create(asn1_type_definition_t *type_def) {
  asn1_value_t *value = calloc(1, sizeof(*value));
  value->field = type_def;
  return value;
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
    if (child->field->value_type == ASN1_REFERENCE_TYPE) {
      child = child->children[0];
    }
    if (strcmp(child->field->name, child_name) == 0)
      return child;
  }
  return NULL;
}

void print_field(asn1_type_definition_t *field, int indent) {
  const char *tag_number_str = tag_number_t_toString(field->value_type);
  char type_name[40] = {0};
  if (field->value_type == ASN1_REFERENCE_TYPE)
    // sprintf(type_name, "%s", field->children[0]->name);
    sprintf(type_name, "%s", field->reference->name);
  else if (field->value_type == ASN1_CHOICE)
    sprintf(type_name, "%s", "CHOICE");
  else if (field->value_type == ASN1_SEQUENCE_OF)
    sprintf(type_name, "%s", "SEQUENCE OF");
  else
    sprintf(type_name, "%s", tag_number_str);
  char str[100] = {0};
  if (field->context.tagging_method == EXPLICIT)
    sprintf(str, "[%d] EXPLICIT %s", field->context.tag_number, type_name);
  else if (field->context.tagging_method == IMPLICIT)
    sprintf(str, "[%d] IMPLICIT %s", field->context.tag_number, type_name);
  else
    sprintf(str, "%s", type_name);

  if (field->value_type == ASN1_SEQUENCE_OF || field->value_type ==
                                                  ASN1_SET_OF) {
    strcat(str, " OF");
  }
  if (field->context.required == false) {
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
    // sprintf(type_name, "%s", value->field->children[0]->name);
    sprintf(type_name, "%s", value->field->reference->name);
  else if (value->field->value_type == ASN1_CHOICE)
    sprintf(type_name, "%s", "CHOICE");
  else if (value->field->value_type == ASN1_SEQUENCE_OF)
    sprintf(type_name, "%s", "SEQUENCE OF");
  else
    sprintf(type_name, "%s", tag_number_str);
  char str[40] = {0};
  if (value->field->context.tagging_method == EXPLICIT) {
    sprintf(str, "[%d] EXPLICIT %s", value->field->context.tag_number,
            type_name);
  } else if (value->field->context.tagging_method == IMPLICIT)
    sprintf(str, "[%d] IMPLICIT %s", value->field->context.tag_number,
            type_name);
  else
    sprintf(str, "%s", type_name);

  if (value->field->value_type == ASN1_SEQUENCE_OF ||
      value->field->value_type == ASN1_SET_OF) {
    strcat(str, " OF");
  }
  if (value->field->context.required == false) {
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
    } else if (value->tlv->count <= 0 &&
               value->field->value_type != ASN1_CHOICE) {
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

static bool is_primitive_type(const asn1_type_definition_t *type_def) {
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

static bool is_constructed_type(const asn1_type_definition_t *type_def) {
  return type_def->value_type == ASN1_SET ||
         type_def->value_type == ASN1_SEQUENCE ||
         type_def->value_type == ASN1_SET_OF ||
         type_def->value_type == ASN1_SEQUENCE_OF;
}

static tag_number_t
get_expected_der_tag_number(const asn1_type_definition_t *type_def) {
  switch (type_def->value_type) {
  case ASN1_SEQUENCE_OF:
    return SEQUENCE;
  case ASN1_SET_OF:
    return SET;
  default:
    return type_def->value_type;
  }
  return -1;
}

static type_t
get_expected_der_tag_type(const asn1_type_definition_t *type_def) {
  if (is_primitive_type(type_def))
    return PRIMITIVE;
  else if (is_constructed_type(type_def))
    return CONSTRUCTED;
  return -1;
}

bool validate_tag(const asn1_type_definition_t *type_def,
                  const der_element_t *der_element, asn1_type_context_t ctx) {
  tagging_method_t tagging_method = ctx.tagging_method;
  int tag_number = ctx.tag_number;
  tag_number_t expected_der_tag_num = get_expected_der_tag_number(type_def);
  type_t expected_der_tag_type = get_expected_der_tag_type(type_def);
  asn1_type_t value_type = type_def->value_type;

  if (value_type == ASN1_REFERENCE_TYPE) {
    if (type_def->count != 1)
      return false;
    asn1_type_definition_t *child_def = type_def->children[0];
    tagging_method = ctx.tagging_method;
    tag_number = ctx.tag_number;
    expected_der_tag_num = get_expected_der_tag_number(child_def);
    expected_der_tag_type = get_expected_der_tag_type(child_def);
    value_type = child_def->value_type;
  }

  if (tagging_method == NONE) {
    if (value_type == ASN1_ANY) {
      return true;
    } else {
      return der_element->tag.type == expected_der_tag_type &&
             der_element->tag.class == UNIVERSAL &&
             expected_der_tag_num == der_element->tag.number;
    }
  } else if (tagging_method == IMPLICIT) {
    if (value_type == ASN1_ANY) {
      return der_element->tag.class == CONTEXT_SPECIFIC &&
             der_element->tag.number == tag_number;
    } else {
      return der_element->tag.type == expected_der_tag_type &&
             der_element->tag.class == CONTEXT_SPECIFIC &&
             tag_number == der_element->tag.number;
    }
  } else if (tagging_method == EXPLICIT) {
    bool is_outer_tag_valid = der_element->tag.type == CONSTRUCTED &&
                              der_element->tag.class == CONTEXT_SPECIFIC &&
                              tag_number == der_element->tag.number;
    if (is_outer_tag_valid == false)
      return false;
    if (der_element->count != 1)
      return false;
    if (value_type == ASN1_ANY)
      return true;
    der_element_t *inner_der = der_element->children[0];
    return inner_der->tag.type == expected_der_tag_type &&
           inner_der->tag.number == expected_der_tag_num &&
           inner_der->tag.class == UNIVERSAL;
  }
  return false;
}

static int get_required_count(asn1_type_definition_t *type_def, int i) {
  int required_count = 0;
  for (int j = i; j < type_def->count; j++) {
    if (type_def->children[j]->context.required)
      required_count++;
  }
  return required_count;
}

static bool bind_sequence(asn1_type_definition_t *type_def,
                          asn1_type_context_t ctx, der_element_t *der_element,
                          asn1_value_t **out) {
  asn1_value_t *value = asn1_value_create(type_def);
  value->tlv = der_element;
  *out = value;

  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  int der_element_index = 0;
  for (int i = 0; i < type_def->count; i++) {
    asn1_type_definition_t *child_type_def = type_def->children[i];
    der_element_t *current_der_element = NULL;
    if (der_element->count > 0 && der_element_index < der_element->count)
      current_der_element = der_element->children[der_element_index];
    asn1_value_t *child_value = NULL;
    bool matches = validate_der(child_type_def, current_der_element,
                                child_type_def->context);
    bool is_mandatory = child_type_def->context.required &&
                        child_type_def->context.has_default == false;
    if (is_mandatory) {
      if (matches) {
        der_element_index++;
        bind_schema(child_type_def, child_type_def->context,
                    current_der_element, &child_value);
        asn1_value_add_child(value, child_value);
      }
    } else {
      if (!matches) {
        asn1_value_t *child_val = asn1_value_create(child_type_def);
        asn1_value_add_child(value, child_val);
      } else {
        int der_values_left = der_element->count - der_element_index;
        int required_count = get_required_count(type_def, i);
        if (der_values_left <= required_count) {
          asn1_value_t *child_val = asn1_value_create(child_type_def);
          asn1_value_add_child(value, child_val);
        } else {
          der_element_index++;
          bind_schema(child_type_def, child_type_def->context,
                      current_der_element, &child_value);
          asn1_value_add_child(value, child_value);
        }
      }
    }
  }

  return true;
}

static bool validate_der_sequence(asn1_type_definition_t *type_def,
                                  der_element_t *der_element,
                                  asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;
  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  if (der_element->count > type_def->count)
    return false;
  int der_idx = 0;
  for (int type_idx = 0; type_idx < type_def->count; type_idx++) {
    asn1_type_definition_t *cur_type = type_def->children[type_idx];
    der_element_t *current_der_element = NULL;
    if (der_element->count > 0 && der_idx < der_element->count)
      current_der_element = der_element->children[der_idx];
    int child_types_left = type_def->count - type_idx;
    if (child_types_left < der_element->count - der_idx)
      return false;
    bool matches =
        validate_der(cur_type, current_der_element, cur_type->context);
    bool is_mandatory =
        cur_type->context.required && cur_type->context.has_default == false;
    if (is_mandatory) {
      if (matches)
        der_idx++;
      else
        return false;
    } else {
      if (matches) {
        int der_values_left = der_element->count - der_idx;
        int required_count = get_required_count(type_def, type_idx);
        if (der_values_left > required_count) {
          der_idx++;
        }
      }
    }
  }
  if (der_idx < der_element->count)
    return false;

  return true;
}

static bool bind_sequence_of(asn1_type_definition_t *type_def,
                             asn1_type_context_t ctx,
                             der_element_t *der_element, asn1_value_t **out) {
  asn1_value_t *value = asn1_value_create(type_def);
  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  asn1_type_definition_t *child_type = type_def->children[0];
  asn1_value_t *element_value = NULL;
  for (int i = 0; i < der_element->count; i++) {
    der_element_t *child_element = der_element->children[i];
    bind_schema(child_type, child_type->context, child_element, &element_value);
    asn1_value_add_child(value, element_value);
  }
  value->tlv = der_element;
  *out = value;
  return true;
}

static bool validate_der_sequence_of(asn1_type_definition_t *type_def,
                                     der_element_t *der_element,
                                     asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;

  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  asn1_type_definition_t *child_type = type_def->children[0];
  for (int i = 0; i < der_element->count; i++) {
    der_element_t *child_element = der_element->children[i];
    if (validate_der(child_type, child_element, child_type->context) == false) {
      return false;
    }
  }
  return true;
}

static bool bind_set_of(asn1_type_definition_t *type_def,
                        asn1_type_context_t ctx, der_element_t *der_element,
                        asn1_value_t **out) {
  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  asn1_type_definition_t *item_field = type_def->children[0];
  asn1_value_t *element_value = NULL;
  asn1_value_t *value = asn1_value_create(type_def);
  for (int i = 0; i < der_element->count; i++) {
    der_element_t *item = der_element->children[i];
    bind_schema(item_field, item_field->context, item, &element_value);
    asn1_value_add_child(value, element_value);
  }
  *out = value;
  return true;
}

static bool validate_der_set_of(asn1_type_definition_t *type_def,
                                der_element_t *der_element,
                                asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;
  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  asn1_type_definition_t *item_field = type_def->children[0];
  for (int i = 0; i < der_element->count; i++) {
    der_element_t *item = der_element->children[i];
    if (validate_der(item_field, item, item_field->context) == false)
      return false;
  }
  return true;
}

// TODO:needs a sort based proper implementation
static bool validate_der_set(asn1_type_definition_t *type_def,
                             der_element_t *der_element,
                             asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;
  if (ctx.tagging_method == EXPLICIT) {
    der_element = der_element->children[0];
  }
  asn1_type_definition_t *item_field = type_def->children[0];
  for (int i = 0; i < der_element->count; i++) {
    der_element_t *item = der_element->children[i];
    if (validate_der(item_field, item, item_field->context) == false)
      return false;
  }
  return true;
}

static bool bind_reference(asn1_type_definition_t *type_def,
                           asn1_type_context_t ctx, der_element_t *der_element,
                           asn1_value_t **out) {
  asn1_type_definition_t *referenced_type = type_def->reference;
  asn1_value_t *value = asn1_value_create(referenced_type);
  asn1_value_t *referenced_value = NULL;
  bool matches = bind_schema(referenced_type, type_def->context, der_element,
                             &referenced_value);
  if (!matches)
    return false;
  *out = referenced_value;

  return true;
}

static bool validate_der_reference(asn1_type_definition_t *type_def,
                                   der_element_t *der_element,
                                   asn1_type_context_t ctx) {
  asn1_type_definition_t *referenced_type = type_def->reference;
  bool matches = validate_der(referenced_type, der_element, ctx);
  if (!matches)
    return false;
  return true;
}

static bool bind_choice(asn1_type_definition_t *type_def,
                        asn1_type_context_t ctx, der_element_t *der_element,
                        asn1_value_t **out) {
  asn1_value_t *value = asn1_value_create(type_def);
  for (int i = 0; i < type_def->count; i++) {
    asn1_type_definition_t *option_def = type_def->children[i];
    asn1_value_t *choice_value = NULL;
    if (bind_schema(option_def, option_def->context, der_element,
                    &choice_value)) {
      asn1_value_add_child(value, choice_value);
      value->tlv = der_element;
      *out = value;
      return true;
    }
  }
  return false;
}

static bool validate_der_choice(asn1_type_definition_t *type_def,
                                der_element_t *der_element,
                                asn1_type_context_t ctx) {
  for (int i = 0; i < type_def->count; i++) {
    asn1_type_definition_t *option_def = type_def->children[i];
    asn1_value_t *choice_value = NULL;
    if (validate_der(option_def, der_element, option_def->context)) {
      return true;
    }
  }
  return false;
}

static bool bind_any(asn1_type_definition_t *type_def, asn1_type_context_t ctx,
                     der_element_t *der_element, asn1_value_t **out) {
  asn1_value_t *value = asn1_value_create(type_def);
  value->tlv = der_element;
  *out = value;
  return true;
}

static bool validate_der_any(asn1_type_definition_t *type_def,
                             der_element_t *der_element,
                             asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;
  return true;
}

static bool bind_primitive(asn1_type_definition_t *type_def,
                           asn1_type_context_t ctx, der_element_t *der_element,
                           asn1_value_t **out) {
  asn1_value_t *value = asn1_value_create(type_def);
  value->tlv = der_element;
  *out = value;
  return true;
}

static bool validate_der_primitive(asn1_type_definition_t *type_def,
                                   der_element_t *der_element,
                                   asn1_type_context_t ctx) {
  if (validate_tag(type_def, der_element, ctx) == false)
    return false;
  return true;
}

bool bind_schema(asn1_type_definition_t *type_def, asn1_type_context_t ctx,
                 der_element_t *der_element, asn1_value_t **out) {
  if (validate_der(type_def, der_element, ctx) == false)
    return false;
  if (der_element == NULL) {
    if (ctx.required)
      return false;
    *out = asn1_value_create(type_def);
    return true;
  }
  if (is_primitive_type(type_def)) {
    return bind_primitive(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_SEQUENCE) {
    return bind_sequence(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_SEQUENCE_OF) {
    return bind_sequence_of(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_SET_OF) {
    return bind_set_of(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_ANY) {
    return bind_any(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_REFERENCE_TYPE) {
    return bind_reference(type_def, ctx, der_element, out);
  } else if (type_def->value_type == ASN1_CHOICE) {
    return bind_choice(type_def, ctx, der_element, out);
  }
  return true;
}

bool validate_der(asn1_type_definition_t *type_def, der_element_t *der_element,
                  asn1_type_context_t ctx) {
  if (der_element == NULL) {
    if (ctx.required)
      return false;
    return true;
  }
  if (is_primitive_type(type_def)) {
    return validate_der_primitive(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_SEQUENCE) {
    return validate_der_sequence(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_SEQUENCE_OF) {
    return validate_der_sequence_of(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_SET_OF) {
    return validate_der_set_of(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_SET) {
    return validate_der_set(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_ANY) {
    return validate_der_any(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_REFERENCE_TYPE) {
    return validate_der_reference(type_def, der_element, ctx);
  } else if (type_def->value_type == ASN1_CHOICE) {
    return validate_der_choice(type_def, der_element, ctx);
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
        if (value->field->context.tagging_method == EXPLICIT) {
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
