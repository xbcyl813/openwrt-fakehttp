include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-fakehttp
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

LUCI_TITLE:=LuCI support for FakeHTTP
LUCI_DEPENDS:=+luci-base +fakehttp
LUCI_PKGARCH:=all

ifneq ($(wildcard $(TOPDIR)/feeds/luci/luci.mk),)
include $(TOPDIR)/feeds/luci/luci.mk
else
include $(INCLUDE_DIR)/luci.mk
endif

$(eval $(call BuildPackage,$(PKG_NAME)))