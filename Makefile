# Plain GNU Makefile for environments without Meson or CMake (e.g., Maemo 5 Fremantle SDK).
CXX        ?= g++
AR         ?= ar
PKG_CONFIG ?= pkg-config
PYTHON3    ?= python3
PREFIX     ?= /usr
BUILD_DIR  ?= build-make

VERSION    := $(shell tr -d '\r\n' < VERSION)
PKGS       := libcurl openssl
PKG_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(PKGS))
PKG_LIBS   := $(shell $(PKG_CONFIG) --libs $(PKGS))

CXXFLAGS   ?= -O2
ALL_CXXFLAGS := -std=c++17 -Wall -Wextra $(CXXFLAGS) \
    -Iinclude -I$(BUILD_DIR) \
    -DIRONTLS_DATA_DIR=\"$(PREFIX)/share/irontls\" \
    -DIRONTLS_SOURCE_DATA_DIR=\"$(CURDIR)/certs\" \
    $(PKG_CFLAGS)
ALL_LIBS   := $(PKG_LIBS) -lrt -lpthread

LIB        := $(BUILD_DIR)/libirontls.a
CA_HDR     := $(BUILD_DIR)/irontls_ca_bundle_data.hpp
OBJS       := $(BUILD_DIR)/clock.o $(BUILD_DIR)/tls.o

.PHONY: all test example install clean

all: $(LIB)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(CA_HDR): certs/cacert.pem scripts/embed_ca_bundle.py | $(BUILD_DIR)
	$(PYTHON3) scripts/embed_ca_bundle.py certs/cacert.pem $(CA_HDR)

$(BUILD_DIR)/clock.o: src/clock.cpp include/irontls/clock.hpp | $(BUILD_DIR)
	$(CXX) $(ALL_CXXFLAGS) -c src/clock.cpp -o $@

$(BUILD_DIR)/tls.o: src/tls.cpp include/irontls/tls.hpp include/irontls/clock.hpp $(CA_HDR) | $(BUILD_DIR)
	$(CXX) $(ALL_CXXFLAGS) -c src/tls.cpp -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $(OBJS)

$(BUILD_DIR)/clock-test: tests/clock_test.cpp $(LIB)
	$(CXX) $(ALL_CXXFLAGS) tests/clock_test.cpp $(LIB) $(ALL_LIBS) -o $@

$(BUILD_DIR)/tls-test: tests/tls_test.cpp $(LIB)
	$(CXX) $(ALL_CXXFLAGS) tests/tls_test.cpp $(LIB) $(ALL_LIBS) -o $@

test: $(BUILD_DIR)/clock-test $(BUILD_DIR)/tls-test
	$(BUILD_DIR)/clock-test
	$(PYTHON3) tests/tls_fixture.py $(BUILD_DIR)/tls-test

example: $(LIB)
	$(CXX) $(ALL_CXXFLAGS) examples/https_get.cpp $(LIB) $(ALL_LIBS) -o $(BUILD_DIR)/https-get

install: $(LIB)
	install -d $(DESTDIR)$(PREFIX)/lib/pkgconfig \
	           $(DESTDIR)$(PREFIX)/include/irontls \
	           $(DESTDIR)$(PREFIX)/share/irontls/certs \
	           $(DESTDIR)$(PREFIX)/share/doc/irontls
	install -m 0644 $(LIB) $(DESTDIR)$(PREFIX)/lib/libirontls.a
	install -m 0644 include/irontls/*.hpp $(DESTDIR)$(PREFIX)/include/irontls/
	install -m 0644 certs/cacert.pem $(DESTDIR)$(PREFIX)/share/irontls/certs/cacert.pem
	install -m 0644 LICENSE THIRD_PARTY.md $(DESTDIR)$(PREFIX)/share/doc/irontls/
	sed -e "s|@PREFIX@|$(PREFIX)|g" -e "s|@VERSION@|$(VERSION)|g" irontls.pc.in \
	    > $(DESTDIR)$(PREFIX)/lib/pkgconfig/irontls.pc

clean:
	rm -rf $(BUILD_DIR)
