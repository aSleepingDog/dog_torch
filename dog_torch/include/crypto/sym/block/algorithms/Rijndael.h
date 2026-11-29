#pragma once
#include "export.h"

#include <iostream>
#include <functional>

#include "math/galois_field.h"
#include "utils/environment.h"
#include "utils/compile.h"
#include "serialize/serialize.h"
#include "crypto/sym/sym_base.h"
#include "crypto/sym/block/sym_block_base.h"

namespace dog_torch::crypto::sym::block::algorithm
{
	struct Rijndael
	{
		static const uint8_t SBox[16][16];
		static const uint8_t InvSBox[16][16];
		static const uint8_t MixTable[16];
		static const uint8_t UMixTable[16];
		static const uint8_t round[16];
		static const std::array<uint8_t, 256> GF11B;
		static const std::array<uint8_t, 256> GFi11B;
		static uint8_t xtimes(uint32_t a, uint32_t b);
	};

    struct CPP_API AES : public Algorithm
    {
        AES(uint64_t key_size);
        ~AES() override = default;

		static const Config& allowed_config();
		Config config() const override;
		std::unique_ptr<Algorithm> clone() const override;
		std::string fmt_string() const override;

		uint64_t get_block_size() const override;

		extend_key_func get_extend_key() const override;
		block_cryption_func get_encrypt() const override;
		block_cryption_func get_decrypt() const override;
		block_self_cryption_func get_encrypt_self() const override;
		block_self_cryption_func get_decrypt_self() const override;

		static BinaryData extend_key(const BinaryData& key, uint64_t block_size, uint64_t key_size);

		static bool platform_support();

#if defined(__x86_64__) || defined(_M_X64)
		static BinaryData x64_encoding(const BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static BinaryData x64_decoding(const BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void x64_encoding_self(BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void x64_decoding_self(BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
#elif defined(__aarch64__) || defined(_M_ARM64)
		static BinaryData arm64_encoding(const BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static BinaryData arm64_decoding(const BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void arm64_encoding_self(BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void arm64_decoding_self(BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
#endif
		static void en_middle0(std::array<uint8_t, 16>& datablock);
		static void en_middle1(std::array<uint8_t, 16>& datablock);
		static void de_middle0(std::array<uint8_t, 16>& datablock);
		static void de_middle1(std::array<uint8_t, 16>& datablock);
		static BinaryData normal_encoding(const BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static BinaryData normal_decoding(const BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void normal_encoding_self(BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void normal_decoding_self(BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);

		static BinaryData encoding(const BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static BinaryData decoding(const BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);

		static void encoding_self(BinaryData& plain, uint64_t block_size, const BinaryData& key, uint64_t key_size);
		static void decoding_self(BinaryData& crypt, uint64_t block_size, const BinaryData& key, uint64_t key_size);
    };
}