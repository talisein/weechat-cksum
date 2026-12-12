WEECHAT_INC ?= /usr/local/include/weechat

CFLAGS   = -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE -std=c11 -fPIC -Wall -Wextra -O3 -fvisibility=hidden -I$(WEECHAT_INC)
CXXFLAGS = -D_GNU_SOURCE -std=c++26 -freflection -fPIC -Wall -Wextra -O2 -g -fvisibility=hidden -Iinclude -I$(WEECHAT_INC)

all : cksum.so cksumpp.so

cksum.o : cksum.c
	gcc $(CFLAGS) -c cksum.c

cksum.so : cksum.o
	gcc -std=c11 -shared -fPIC -O3 -fvisibility=hidden -o cksum.so cksum.o

cksumpp.o : cksum.cpp include/wee/weechat.hpp
	g++ $(CXXFLAGS) -c cksum.cpp -o cksumpp.o

cksumpp.so : cksumpp.o
	g++ -shared -fPIC -o cksumpp.so cksumpp.o -lgcrypt

PLUGINDIR ?= $(HOME)/.local/share/weechat/plugins

install : installc

installc : cksum.so
	mkdir -p $(PLUGINDIR)
	cp cksum.so $(PLUGINDIR)/cksum.so

installcc : cksumpp.so
	mkdir -p $(PLUGINDIR)
	cp cksumpp.so $(PLUGINDIR)/cksumpp.so

clean :
	rm -f cksum.so cksum.o cksumpp.so cksumpp.o

.PHONY : all install installc installcc clean
