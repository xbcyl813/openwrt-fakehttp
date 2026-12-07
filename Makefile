.PHONY: help check sync pack

PKG_NAME ?= fakehttp
VERSION ?= 0.1.0
SDK_DIR ?= $(HOME)/openwrt-sdk

help:
	@echo "Targets:"
	@echo "  make check   - 检查 sh/js 语法与 Makefile 缩进"
	@echo "  make sync    - 同步包目录到 $(SDK_DIR)/package/"
	@echo "  make pack    - 打包当前仓库源码为发布归档"

check:
	@sh -n fakesip/files/*.sh fakesip/files/*.init 2>/dev/null || true
	@sh -n fakehttp-ctl.sh fakehttp.init 2>/dev/null || true
	@node --check luci-app-*/htdocs/luci-static/resources/view/*/overview.js 2>/dev/null || true

sync:
	@test -d "$(SDK_DIR)/package" || (echo "SDK_DIR not found: $(SDK_DIR)" && exit 1)
	@for d in fakesip luci-app-fakesip fakehttp luci-app-fakehttp; do \
		if [ -d "$$d" ]; then \
			rm -rf "$(SDK_DIR)/package/$$d"; \
			cp -r "$$d" "$(SDK_DIR)/package/"; \
		fi; \
	done

pack:
	@mkdir -p dist
	@tar -czf "dist/$(PKG_NAME)-$(VERSION).tar.gz" \
		--exclude='.git' --exclude='dist' --exclude='sdk' .
