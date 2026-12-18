TARGET := evtest

CFLAGS +=

all: $(TARGET)

$(TARGET): evtest.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

install:
	cp $(TARGET) $(ROOT_DIR)/usr/bin/ -f

clean:
	rm -f $(TARGET)