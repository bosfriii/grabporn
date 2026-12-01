TARGET := iphone:clang:latest:15.0
ARCHS := arm64 arm64e

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := StealthKit

StealthKit_FILES := Tweak.xm
StealthKit_CFLAGS := -fobjc-arc -O2 -Wno-deprecated-declarations
StealthKit_FRAMEWORKS := Foundation UIKit Security AdSupport CoreFoundation
StealthKit_LIBRARIES := substrate

include $(THEOS_MAKE_PATH)/tweak.mk
