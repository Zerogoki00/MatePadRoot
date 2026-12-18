.PHONY: all debug release clean

all: debug

debug:
	./gradlew :app:assembleDebug

release:
	./gradlew :app:assembleRelease

clean:
	./gradlew clean
