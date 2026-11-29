#ifndef ENVIROMENT_H
#define ENVIROMENT_H

#if defined(_WIN32)
#define DOG_TORCH_CURRENT_OS OS::Windows
#define DOG_TORCH_WINDOWS
#elif defined(__ANDROID__)
#define DOG_TORCH_CURRENT_OS OS::Android
#define DOG_TORCH_ANDROID
#elif defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_IPHONE
#define DOG_TORCH_CURRENT_OS OS::IOS
#define DOG_TORCH_IOS
#elif TARGET_OS_MAC
#define DOG_TORCH_CURRENT_OS OS::MacOS
#define DOG_TORCH_MACOS
#else
#define DOG_TORCH_CURRENT_OS OS::Unknown
#endif
#elif defined(__linux__)
#define DOG_TORCH_CURRENT_OS OS::Linux
#define DOG_TORCH_LINUX
#elif defined(__FreeBSD__)
#define DOG_TORCH_CURRENT_OS OS::FreeBSD
#define DOG_TORCH_FREEBSD
#elif defined(__unix__) || defined(__unix)
#define DOG_TORCH_CURRENT_OS OS::Unix
#define DOG_TORCH_UNIX
#else
#define DOG_TORCH_CURRENT_OS OS::Unknown
#endif

#if defined(_M_X64) || defined(__x86_64__) || defined(__amd64__)
#define DOG_TORCH_CURRENT_ARCH Arch::X86_64
#define DOG_TORCH_X86_64
#elif defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
#define DOG_TORCH_CURRENT_ARCH Arch::Arm64
#define DOG_TORCH_ARM64
#elif defined(__riscv) && (__riscv_xlen == 64)
#define DOG_TORCH_CURRENT_ARCH Arch::RISC_V64
#define DOG_TORCH_RISC_V64
#else
#define DOG_TORCH_CURRENT_ARCH Arch::Unknown
#endif

#if defined(__clang__)
#define DOG_TORCH_CURRENT_COMPILER Compilor::Clang
#define DOG_TORCH_CLANG
#elif defined(__GNUC__)
#define DOG_TORCH_CURRENT_COMPILER Compilor::GUNC
#define DOG_TORCH_GUNC
#elif defined(_MSC_VER)
#define DOG_TORCH_CURRENT_COMPILER Compilor::MSVC
#define DOG_TORCH_MSVC
#else
#define DOG_TORCH_CURRENT_COMPILER Compilor::Unknown
#endif

namespace dog_torch::utils
{
	enum class OS
	{
		Windows,
		Unix,
		Linux,
		Android,
		MacOS,
		IOS,
		FreeBSD,
		Unknown
	};

	consteval OS this_OS()
	{
		return DOG_TORCH_CURRENT_OS;
#undef DOG_TORCH_CURRENT_OS
	}

	enum class Arch
	{
		X86_64,
		Amd64 = X86_64,
		Arm64,
		Aarch64 = Arm64,
		RISC_V64,
		Unknown
	};

	consteval Arch this_Arch()
	{
		return DOG_TORCH_CURRENT_ARCH;
#undef DOG_TORCH_CURRENT_ARCH
	}

	enum class Compilor
	{
		GUNC,
		Clang,
		MSVC,
		Unknown
	};

	consteval Compilor this_Compiler()
	{
		return DOG_TORCH_CURRENT_COMPILER;
#undef DOG_TORCH_CURRENT_COMPILER
	}
}
#endif // !ENVIROMENT_H