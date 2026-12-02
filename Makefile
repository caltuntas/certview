CFLAGS = -g -Wall -Wextra -Wconversion -Wsign-conversion
#SANITIZER_FLAGS = -fsanitize=address -fno-omit-frame-pointer -g -O1
all:
	gcc $(CFLAGS) main.c der.c asn1.c oid.c bigint.c x509.c integer.c der_view.c -o certview

test:
	gcc $(CFLAGS) $(SANITIZER_FLAGS) test-framework/unity.c der.c der_view.c integer.c test_der.c -o test_der.out
	./test_der.out

	gcc $(CFLAGS) test-framework/unity.c ecdsa.c bigint.c test_ecdsa.c -o test_ecdsa.out
	./test_ecdsa.out

	gcc $(CFLAGS) test-framework/unity.c der.c der_view.c integer.c asn1.c bigint.c oid.c test_asn1.c -o test_asn1.out
	./test_asn1.out

	gcc $(CFLAGS) test-framework/unity.c bigint.c test_custom_assertions.c test_bigint.c -o test_bigint.out
	./test_bigint.out

	gcc $(CFLAGS) test-framework/unity.c der.c der_view.c integer.c asn1.c x509.c bigint.c oid.c test_decode.c -o test_decode.out
	./test_decode.out

	gcc $(CFLAGS) test-framework/unity.c oid.c test_oid.c -o test_oid.out
	./test_oid.out

	gcc $(CFLAGS) test-framework/unity.c x509.c asn1.c oid.c bigint.c der.c der_view.c integer.c sha256.c ecdsa.c test_custom_assertions.c test_x509.c -o test_x509.out
	./test_x509.out

	gcc $(CFLAGS) test-framework/unity.c sha256.c test_sha256.c -o test_sha256.out
	./test_sha256.out

	gcc $(CFLAGS) test-framework/unity.c integer.c test_integer.c -o test_integer.out
	./test_integer.out

clean:
	rm -rf *.out *.o *.dSYM

.PHONY: test
