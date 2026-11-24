#include <stdio.h>
#include "der_view.h"

void der_print_hex(const uint8_t *data,size_t len)
{
  for (size_t i=0;i<len; i++) {
    printf("%02X ",data[i]);
  }
}

//TODO:convert it to to_string and put it under test
//TODO:accept CLI argument for decoding bytes as DER structure similar to echo "3006020101020102" | xxd -r -p | openssl asn1parse -inform DER
static void der_print_element_tree_indented(const der_element_t *node,int indent) 
{
  const char *tag_number_str=tag_number_t_toString(node->tag.number);
  char str[20]={0};
  if(node->tag.class==CONTEXT_SPECIFIC){
    snprintf(str,sizeof(str),"[%u]",node->tag.number);
    tag_number_str=str;
  } 
  const char *type_str=type_t_toString(node->tag.type);
  printf("%*s %s(%s,len=%zu):",indent,"",tag_number_str,type_str,node->value_len);
	if (node->count > 0) {
		der_print_hex(node->start,node->header_len);
		printf("\n");
		for(size_t i=0; i<node->count; i++){
			der_print_element_tree_indented(node->children[i],indent+2);
		}
	}else {
		der_print_hex(node->start,node->header_len);
		printf("\n");
		printf("%*s ",indent+2,"");
		der_print_hex(node->value,node->value_len);
		printf("\n");
  } 
}

void der_print_element_tree(const der_element_t *node) 
{
  der_print_element_tree_indented(node,0);
}

