#pragma once
#include "export.h"

#include <iostream>
#include <functional>

#include "math/math.h"
#include "serialize/serialize.h"
#include "crypto/sym/sym_base.h"
#include "crypto/sym/block/sym_block_base.h"
#include "async/thread/async_thread_base.h"
#include "serialize/stream.h"

namespace dog_torch::crypto::sym::block::mode
{
	class CPP_API GCM : public Mode
	{
	private:
		uint64_t shift_ = 0;
		uint64_t tag_out_ = 0;
		BinaryData aad_;
		BinaryData iv_;
	public:
		using UInt128 = dog_torch::math::number::UnsignedInteger128;
		GCM(const BinaryData& iv, uint64_t shift, const padding::Padding& padding, const BinaryData& a, uint64_t tag_out);

		~GCM() override = default;

		GCM(const GCM& other);
		GCM& operator=(const GCM& other);
		GCM(GCM&& other) noexcept;
		GCM& operator=(GCM&& other) noexcept;

		std::unique_ptr<Mode> clone() const override;
		static const Config& params_config();
		Config config() const override;
		std::string fmt_string() const override;
		Value serialize() const override;

		bool set_uint64_param(const std::string& param, uint64_t value) override;
		bool set_string_param(const std::string& param, const std::string& value) override;
		bool set_binary_param(const std::string& param, const BinaryData& value) override;

		bool check(const algorithm::Algorithm& algorithm) const override;

		crypt_func get_mult_encrypt() const override;
		crypt_func get_mult_decrypt() const override;

		stream_crypt_func get_stream_encrypt() const override;
		stream_crypt_func get_stream_decrypt() const override;

		static void incr(BinaryData& conter, uint64_t s_bit);

		static UInt128 mult(const UInt128& x, const UInt128& y);
		static BinaryData GHASH(const UInt128& h, const BinaryData& x);

		static UInt128 mult(const UInt128& b, const std::vector<std::array<UInt128, 16>>& table);
		static std::vector<std::array<UInt128, 16>> mult_table(const UInt128& a);
		static BinaryData GHASH(const std::vector<std::array<UInt128, 16>>& t, const BinaryData& x);

		static UInt128 tran_u128(std::vector<uint8_t>::const_iterator start, std::vector<uint8_t>::const_iterator end);
		static BinaryData tran_bin(const UInt128& n);
		static uint64_t fill_size(uint64_t l);

		static BinaryData encrypt(
			const BinaryData& plain,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm, padding::padding_func padding,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out
		);
		static BinaryData decrypt(
			const BinaryData& crypt,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm, padding::padding_func unpadding,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out
		);
		static bool decrypt_verify(
			const BinaryData& crypt,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out
		);

		static void encrypt_stream(
			std::istream& plain, uint64_t total, std::ostream& crypt,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm, padding::padding_func padding,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out,
			std::function<uint8_t(uint64_t, uint64_t)> onRunning = alwaysRunning
		);
		static void decrypt_stream(
			std::istream& crypt, uint64_t total, std::ostream& plain,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm, padding::padding_func unpadding,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out,
			std::function<uint8_t(uint64_t, uint64_t)> onRunning = alwaysRunning
		);
		static bool decrypt_verify_stream(
			std::istream& crypt, uint64_t total,
			const BinaryData& available_key,
			const algorithm::Algorithm& algorithm,
			const BinaryData& iv, uint64_t shift, const BinaryData& acc, uint64_t tag_out,
			std::function<uint8_t(uint64_t, uint64_t)> onRunning = alwaysRunning
		);
	};
}