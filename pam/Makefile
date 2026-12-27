CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -fPIC
LDFLAGS ?= -shared -lpam
TARGET = pam_epassh.so

all: $(TARGET)

$(TARGET): pam_epassh.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

install: $(TARGET)
	install -D -m 0644 $(TARGET) $(DESTDIR)/lib/security/$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all install clean
