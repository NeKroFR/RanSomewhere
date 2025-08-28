CC = x86_64-w64-mingw32-gcc
CFLAGS = -Wall -g -MMD -MP -ffunction-sections -fdata-sections
LDFLAGS = -lws2_32 -lbcrypt -Wl,--gc-sections

COMMON_SRC = client/aes.c client/common.c client/files.c client/utils.c
COMMON_OBJ = $(COMMON_SRC:client/%.c=%.o)

ENCRYPT_SRC = client/main_encrypt.c client/config.c client/delete.c client/encrypt.c client/keygen.c
ENCRYPT_OBJ = $(ENCRYPT_SRC:client/%.c=%.o)
ENCRYPT_EXEC = RanSomewhere.exe

DECRYPT_SRC = client/main_decrypt.c client/decrypt.c
DECRYPT_OBJ = $(DECRYPT_SRC:client/%.c=%.o)
DECRYPT_EXEC = Decrypt.exe

DEPS = $(COMMON_OBJ:.o=.d) $(ENCRYPT_OBJ:.o=.d) $(DECRYPT_OBJ:.o=.d)

all: $(ENCRYPT_EXEC) $(DECRYPT_EXEC)


$(ENCRYPT_EXEC): $(ENCRYPT_OBJ) $(COMMON_OBJ)
	$(CC) -o $@ $^ $(LDFLAGS)

$(DECRYPT_EXEC): $(DECRYPT_OBJ) $(COMMON_OBJ)
	$(CC) -o $@ $^ $(LDFLAGS)

%.o: client/%.c
	$(CC) -c $< $(CFLAGS)

clean:
	rm -f $(ENCRYPT_OBJ) $(DECRYPT_OBJ) $(COMMON_OBJ) $(DEPS) $(ENCRYPT_EXEC) $(DECRYPT_EXEC)

-include $(DEPS)

.PHONY: all clean
