CC = gcc
CFLAGS = -Wall -Wextra -O2 -D_GNU_SOURCE
LDFLAGS = -lssl -lcrypto
TARGET = imager
SRC = src/imager.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)
	strip $(TARGET)
	@echo "  Built: $(TARGET)"

clean:
	rm -f $(TARGET)
	@echo "  Cleaned"

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/
	@echo "  Installed to /usr/local/bin/$(TARGET)"

test: $(TARGET)
	@echo "  Testing $(TARGET)..."
	dd if=/dev/zero bs=1M count=10 of=/tmp/test_source.img 2>/dev/null
	./$(TARGET) --output /tmp/test_output.bin --source /tmp/test_source.img --verify
	rm -f /tmp/test_source.img /tmp/test_output.bin
	@echo "  Test complete"
