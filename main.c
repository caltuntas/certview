#include "asn1.h"
#include "der.h"
#include "x509.h"
#include <netdb.h>
#include <regex.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

static const char *CRLFCRLF = "\r\n\r\n";

typedef struct html_header_t {
  char *buffer;
  size_t content_len;
  size_t header_len;
} html_header_t;

typedef struct html_body_t {
  char *buffer;
  size_t current_len;
  size_t len;
} html_body_t;

typedef struct html_response_t {
  html_header_t header;
  html_body_t body;
} html_response_t;

void html_parse_header(html_header_t *header, char *buffer) {
  char *strptr = strstr(buffer, CRLFCRLF);
  if (strptr == NULL)
    return;
  size_t header_len = strptr + strlen(CRLFCRLF) - buffer;
  header->buffer = malloc(sizeof(char) * header_len);
  header->header_len = header_len;
  memcpy(header->buffer, buffer, header_len);
  char *pattern = "Content-Length: ([0-9]+)";
  regex_t regex;
  size_t max_match = 2;
  regmatch_t match[max_match];
  if (regcomp(&regex, pattern, REG_EXTENDED) != 0) {
    perror("regex compilation has failed");
    exit(1);
  }
  if (regexec(&regex, header->buffer, max_match, match, 0) == 0) {
    int start = match[1].rm_so;
    int end = match[1].rm_eo;
    int len = end - start;
    int content_len = strtol(header->buffer + start, NULL, 10);
    header->content_len = content_len;
  }
}

void download(char *url) {
  char protocol[16] = {0};
  char host[256] = {0};
  char path[1024] = {0};

  // TODO:check sscanf security for dynamic inputs
  int n = sscanf(url, "%15[^:]://%255[^/]%1023[^\n]", protocol, host, path);
  if (n != 3) {
    fprintf(stderr, "parse failed (got %d fields)\n", n);
    return;
  }

  // http://i.cf-b.ssl.com/Cloudflare-TLS-I-E1.cer
  struct addrinfo hints = {0}, *res, *res0;
  hints.ai_family = PF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  int error = getaddrinfo(host, protocol, &hints, &res0);
  if (error) {
    fprintf(stderr, "error status=%s", gai_strerror(error));
    exit(1);
  }
  int s = socket(res0->ai_family, res0->ai_socktype, res0->ai_protocol);
  int c = connect(s, res0->ai_addr, res0->ai_addrlen);
  if (c < 0) {
    printf("connection problem");
    exit(1);
  }
  char http_get[1000] = {0};
  sprintf(http_get,
          "GET %s  HTTP/1.1\r\n"
          "Host: %s\r\n"
          "User-Agent: Wget/1.25.0\r\n"
          "Accept: */*\r\n"
          "Accept-Encoding: identity\r\n"
          "Connection: close\r\n"
          "\r\n",
          path, host);
  size_t msglen = strlen(http_get);
  ssize_t bytes_sent = send(s, http_get, msglen, 0);
  if (bytes_sent < 0) {
    perror("send failed");
  } else if (bytes_sent < msglen) {
    printf("bytes < msglen \n");
  } else {
    printf("message sent\n");
  }
  char *reply = malloc(sizeof(*reply) * 10000);
  ssize_t bytes_received = 0;
  size_t total_bytes = 0;
  html_response_t response = {0};
  while (1) {
    char buffer[1024];
    size_t buffer_size = sizeof(buffer);
    bytes_received = recv(s, buffer, buffer_size, 0);
    if (bytes_received < 0) {
      perror("recv failed");
    } else if (bytes_received == 0) {
      perror("recv failed");
      break;
    } else {
      printf("server reply=%s\n", buffer);
    }
    memcpy(reply + total_bytes, buffer, bytes_received);
    total_bytes += bytes_received;
    if (response.header.header_len == 0) {
      html_parse_header(&response.header, reply);
      if (response.header.header_len > 0) {
        response.body.buffer =
            malloc(sizeof(char) * response.header.content_len);
        memcpy(response.body.buffer, reply + response.header.header_len,
               total_bytes - response.header.header_len);
        response.body.current_len = total_bytes - response.header.header_len;
        response.body.len = response.header.content_len;
      }
    } else if (response.body.len != 0) {
      memcpy(response.body.buffer + response.body.current_len, buffer,
             bytes_received);
      response.body.current_len += bytes_received;
    }

    if (response.body.len != 0 &&
        response.body.current_len >= response.body.len) {
      FILE *file = fopen("output.bin", "wb");
      if (file == NULL) {
        perror("Error opening file");
        exit(1);
      }
      size_t bytes_written = fwrite(response.body.buffer, sizeof(unsigned char),
                                    response.body.len, file);
      break;
    }
  }
}

int main(int argc, char **argv) {
  char *file_name = argv[1];

  uint8_t *buffer;
  size_t len;
  FILE *file = fopen(file_name, "rb");
  if (file == NULL) {
    perror("fopen");
    return EXIT_FAILURE;
  }

  fseek(file, 0, SEEK_END);
  len = ftell(file);
  fseek(file, 0, SEEK_SET);
  buffer = malloc(len);
  if (buffer == NULL) {
    perror("malloc");
    fclose(file);
    return EXIT_FAILURE;
  }
  fread(buffer, 1, len, file);
  fclose(file);

  der_element_t tlv = {0};
  der_element_t *root = NULL;
  der_decode_status_t parse_result = der_element_decode(buffer, len, &root);
  asn1_type_definition_t *parent = create_x509_definition();

  asn1_value_t *mapping = NULL;
  bool is_valid = bind_schema(parent,parent->context, root, &mapping);
  decoder_t basic_const_decoder = {0};
  basic_const_decoder.field_value_type = OCTET_STRING;
  basic_const_decoder.decoder_func = decode_basic_constraints;
  decode(mapping, &basic_const_decoder);
  certificate_t *leaf_cert = x509_create_from_asn1(mapping);
  printf("download url:%s\n",
         leaf_cert->tbsCertificate->extensions[2]->value.aia->caIssuers);
  print_debug(is_valid, buffer, len, root, parent, mapping);
  download(leaf_cert->tbsCertificate->extensions[2]->value.aia->caIssuers);

  return EXIT_SUCCESS;
}
