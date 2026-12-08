CC         ?= cc
AR         ?= ar
PKG_CONFIG ?= pkg-config

# por defecto optimizado (entrega). `make DEBUG=1` compila con símbolos de
# depuración y sin optimizar, para usar gdb/lldb o valgrind.
ifeq ($(DEBUG),1)
OPTFLAGS := -g -O0
else
OPTFLAGS := -O2
endif

CFLAGS   := -std=c11 -Wall -Wextra -pedantic $(OPTFLAGS) -pthread
LDFLAGS  := -pthread

# `make SANITIZE=1` compila con AddressSanitizer y UBSan (detectan accesos
# fuera de rango, uso después de free, leaks y comportamiento indefinido).
# Hacer `make clean` antes de cambiar entre esto y el build normal.
ifeq ($(SANITIZE),1)
SANFLAGS := -g -fsanitize=address,undefined -fno-omit-frame-pointer
CFLAGS   += $(SANFLAGS)
LDFLAGS  += $(SANFLAGS)
endif
# código del servidor, por módulo (ver README, "Estructura del código")
SRC_DIRS := src/lib src/socks5 src/mgmt src/server

# cada módulo incluye los headers de los otros por nombre ("buffer.h")
CPPFLAGS := $(addprefix -I,$(SRC_DIRS))

# -std=c11 estricto oculta las APIs POSIX (sigaction, pselect, ...) en Linux.
# En macOS no hace falta definirlo, pero selector.c (de la cátedra) incluye
# <sys/signal.h> en vez de <signal.h> y ahí no se declara sigaction().
ifeq ($(shell uname -s),Darwin)
CPPFLAGS += -include signal.h
else
CPPFLAGS += -D_POSIX_C_SOURCE=200809L
endif

# recursivas (=) a propósito: `make` no necesita tener check instalado.
# -I -> -isystem para que -pedantic no reporte warnings de los headers de check.
CHECK_CFLAGS = $(shell $(PKG_CONFIG) --cflags check | sed 's/-I/-isystem /g')
CHECK_LIBS   = $(shell $(PKG_CONFIG) --libs check)

BUILD  := build
SERVER := $(BUILD)/socks5d
CLIENT := $(BUILD)/socks5ctl
LIB    := $(BUILD)/libsocks5.a

LIB_SRCS  := $(filter-out src/server/main.c,$(foreach d,$(SRC_DIRS),$(wildcard $(d)/*.c)))
LIB_OBJS  := $(LIB_SRCS:src/%.c=$(BUILD)/obj/%.o)
MAIN_OBJ  := $(BUILD)/obj/server/main.o

# tests unitarios: uno por módulo, en tests/unit/
TEST_SRCS := $(wildcard tests/unit/*_test.c)
TEST_BINS := $(TEST_SRCS:tests/unit/%.c=$(BUILD)/test/%)

# cliente de administración: src/client/ no entra en la biblioteca
CLIENT_SRCS := $(wildcard src/client/*.c)
CLIENT_OBJS := $(CLIENT_SRCS:src/%.c=$(BUILD)/obj/%.o)

.PHONY: all server client test clean check-deps

all: $(SERVER) $(CLIENT)

server: $(SERVER)

client: $(CLIENT)

$(SERVER): $(MAIN_OBJ) $(LIB)
	$(CC) $(LDFLAGS) -o $@ $^

$(CLIENT): $(CLIENT_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

# Los tests se linkean contra la biblioteca: si un test hace #include "x.c"
# (como los de la cátedra), el linker no toma x.o y no hay símbolos duplicados.
$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(BUILD)/obj/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/test/%: tests/unit/%.c $(LIB) | check-deps
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CHECK_CFLAGS) -MMD -MP -MF $@.d -MT $@ \
		-o $@ $< $(LIB) $(LDFLAGS) $(CHECK_LIBS)

# corre todos los tests aunque alguno falle, y falla si falló alguno
test: $(TEST_BINS)
	@failed=""; \
	for t in $(TEST_BINS); do \
		echo "== $$t"; \
		./$$t || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "FALLARON:$$failed"; exit 1; fi

check-deps:
	@$(PKG_CONFIG) --exists check || { \
		echo "error: no se encontró la librería 'check' con $(PKG_CONFIG)" >&2; \
		exit 1; }

clean:
	rm -rf $(BUILD)

-include $(LIB_OBJS:.o=.d) $(MAIN_OBJ:.o=.d) $(CLIENT_OBJS:.o=.d) $(TEST_BINS:=.d)
