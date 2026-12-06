include $(TOPDIR)/rules.mk

PKG_NAME:=fakehttp
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=MikeWang000000

include $(INCLUDE_DIR)/package.mk

define Package/fakehttp
	SECTION:=net
	CATEGORY:=Network
	TITLE:=FakeHTTP packet obfuscation daemon for OpenWrt
	DEPENDS:=+libnetfilter-queue +kmod-nft-queue +nftables +jshn
endef

define Package/fakehttp/description
	FakeHTTP daemon and fw4 integration scripts for TCP packet obfuscation.
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra \
		-DPROGNAME=\"$(PKG_NAME)\" -DVERSION=\"$(PKG_VERSION)\" \
		-I$(STAGING_DIR)/usr/include \
		-o $(PKG_BUILD_DIR)/fakehttp \
		./src/fakehttp.c \
		-L$(STAGING_DIR)/usr/lib -lnetfilter_queue
endef

define Package/fakehttp/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/fakehttp $(1)/usr/sbin/fakehttp
	$(INSTALL_BIN) ./files/fakehttp-ctl.sh $(1)/usr/sbin/fakehttp-ctl

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/fakehttp.init $(1)/etc/init.d/fakehttp

	$(INSTALL_DIR) $(1)/etc/hotplug.d/firewall
	$(INSTALL_BIN) ./files/99-fakehttp.hotplug $(1)/etc/hotplug.d/firewall/99-fakehttp
endef

$(eval $(call BuildPackage,fakehttp))