include config.mk

TARGET := armd
TARGET_ASAN := armd_asan
TARGET_TSAN := armd_tsan

ifeq ($(CONFIG_DAEMON_ASAN),y)
DAEMON_BUILD := $(TARGET_ASAN)
else ifeq ($(CONFIG_DAEMON_TSAN),y)
DAEMON_BUILD := $(TARGET_TSAN)
else
DAEMON_BUILD := $(TARGET)
endif

# sendcmd only rely on following objects
SENDCMD_OBJS := debug/sendcmd.o lib/cJSON.o

CFLAGS += -I$(DAEMON_DIR)/include -I$(DAEMON_DIR) -I$(CODE_DIR)/include
CFLAGS += -MMD -MP #-DDEBUG
LDFLAGS += -lpthread

ASAN_OBJS := $(foreach obj,$(OBJS-y),$(dir $(obj))asan_$(notdir $(obj)))
TSAN_OBJS := $(foreach obj,$(OBJS-y),$(dir $(obj))tsan_$(notdir $(obj)))
SAN_CFLAGS := -g -O1 -fno-omit-frame-pointer
# Sanitizer runtime is linked dynamically (libasan.so.8 / libtsan.so.2).
# Runtime libraries and their dependencies (libstdc++.so.6, libgcc_s.so.1,
# libm.so.6) are installed into $(ROOT_DIR)/lib64 by pzx_board/Makefile.

DEPS := $(sort $(OBJS-y:.o=.d) $(SENDCMD_OBJS:.o=.d))

all: $(DAEMON_BUILD) sendcmd

$(TARGET): $(OBJS-y)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	$(CROSS_COMPILER_PREFIX)strip $@

$(TARGET_ASAN): $(ASAN_OBJS)
	$(CC) $(CFLAGS) $(SAN_CFLAGS) -fsanitize=address -o $@ $^ $(LDFLAGS) -lm

$(TARGET_TSAN): $(TSAN_OBJS)
	$(CC) $(CFLAGS) $(SAN_CFLAGS) -fsanitize=thread -o $@ $^ $(LDFLAGS) -lm

define sanitizer_rules
$(dir $(1))asan_$(notdir $(1)): $(1:.o=.c)
	$$(CC) $$(CFLAGS) $$(SAN_CFLAGS) -fsanitize=address -c $$< -o $$@
$(dir $(1))tsan_$(notdir $(1)): $(1:.o=.c)
	$$(CC) $$(CFLAGS) $$(SAN_CFLAGS) -fsanitize=thread -c $$< -o $$@
endef
$(foreach obj,$(OBJS-y),$(eval $(call sanitizer_rules,$(obj))))

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

sendcmd: $(SENDCMD_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

install: $(DAEMON_BUILD) sendcmd
	cp -f $(DAEMON_BUILD) $(ROOT_DIR)/usr/bin/$(TARGET)
	cp -f sendcmd $(ROOT_DIR)/usr/bin/

clean:
	rm -f $(TARGET) $(TARGET_ASAN) $(TARGET_TSAN) sendcmd $(OBJS-y) $(SENDCMD_OBJS) $(DEPS)
	rm -f $(ASAN_OBJS) $(TSAN_OBJS) $(ASAN_OBJS:.o=.d) $(TSAN_OBJS:.o=.d)

-include $(DEPS) $(ASAN_OBJS:.o=.d) $(TSAN_OBJS:.o=.d)

.PHONY: all install clean check-obj
check-obj:
	@for f in $$(find . -name '*.c' | sed 's|^\./||' | sort); do \
		o=$${f%.c}.o; \
		case " $(OBJS-y) $(SENDCMD_OBJS) " in \
			*" $$o "*) ;; \
			*) echo "un registered file: $$f" ;; \
		esac; \
	done
