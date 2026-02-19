ARCHS = arm64
TARGET := iphone:clang:16.5:15.0
INSTALL_TARGET_PROCESSES = TrollAgent

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = TrollAgentActivation
TrollAgentActivation_FILES = Tweak.x
TrollAgentActivation_CFLAGS = -fobjc-arc -Wno-unused-variable -Wno-unused-function
TrollAgentActivation_FRAMEWORKS = Foundation Security

include $(THEOS_MAKE_PATH)/tweak.mk
