.PHONY: all debug release clean

all: debug

debug:
	./gradlew :app:assembleDebug

release:
	./gradlew :app:assembleRelease

clean:
	./gradlew clean
	rm -f app/src/main/jni/splicehelper app/src/main/jni/launcher app/src/main/jni/tiny_rshd
