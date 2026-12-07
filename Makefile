include $(TOPDIR)/rules.mk

PKG_NAME:=fakesip
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=OpenWrt Community

include $(INCLUDE_DIR)/package.mk

define Package/fakesip
	SECTION:=net
	CATEGORY:=Network
	TITLE:=FakeSIP DPI obfuscation daemon for OpenWrt (fw4)
	DEPENDS:=+libmnl +libnetfilter-queue +nftables +kmod-nft-queue +kmod-nf-conntrack
endef

define Package/fakesip/description
	FakeSIP sends spoofed SIP INVITE/SDP or custom UDP packets using NFQUEUE
	and raw sockets to obfuscate initial UDP flows on OpenWrt fw4 (nftables).
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		-O2 -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/fakesip \
		$(PKG_BUILD_DIR)/fakesip.c \
		$(TARGET_LDFLAGS) -lmnl -lnetfilter_queue
endef

define Package/fakesip/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/fakesip $(1)/usr/bin/fakesip

	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/fakesip
	$(INSTALL_CONF) ./files/fakesip.config $(1)/etc/config/fakesip

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/fakesip.init $(1)/etc/init.d/fakesip

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/fakesip.hotplug $(1)/etc/hotplug.d/iface/95-fakesip

	$(INSTALL_DIR) $(1)/usr/share/fakesip
	$(INSTALL_BIN) ./files/log_trim.sh $(1)/usr/share/fakesip/log_trim.sh
endef

define Package/fakesip/conffiles
/etc/config/fakesip
/etc/fakesip/
endef

$(eval $(call BuildPackage,fakesip))
