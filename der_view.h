#ifndef DER_VIEW_H
#define DER_VIEW_H

#include <stdint.h>
#include "der.h"

void der_print_element_tree(const der_element_t *root);
void der_print_hex(const uint8_t *data,size_t len);

#endif
