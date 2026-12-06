#include <iostream>
#include <exception>

#include "crypto/hash/algorithms/SHA2.h"
#include "crypto/kdf/kdf_base.h"
#include "serialize/BinaryData.h"

using dog_torch::serialize::BinaryData;

using dog_torch::crypto::hash::algorithm::Algorithm;
using dog_torch::crypto::hash::algorithm::SHA2;

uint64_t error = 0;

void output(uint64_t id, const std::string& alg_str, const BinaryData& ikm, const BinaryData& salt, const BinaryData& info, uint64_t len, const BinaryData& tr, const BinaryData& res)
{
    std::cout << "[id]" << std::endl;
    std::cout << id << std::endl;
    std::cout << "[IKM]" << std::endl;
    std::cout << ikm.to_hex_string(false) << std::endl;
    std::cout << "[SALT]" << std::endl;
    std::cout << salt.to_hex_string(false) << std::endl;
    std::cout << "[INFO]" << std::endl;
    std::cout << info.to_hex_string(false) << std::endl;
    std::cout << "[Lenght]" << std::endl;
    std::cout << len << std::endl;
    std::cout << "[operator]" << std::endl;
    std::cout << alg_str << std::endl;
    std::cout << "[result-okm]" << std::endl;
    std::cout << tr.to_hex_string(false) << std::endl;
    std::cout << "[right-okm]" << std::endl;
    std::cout << res.to_hex_string(false) << std::endl;
    auto t = (tr == res);
    std::cout << std::boolalpha << t << std::endl;
    error += !t;
    std::cout << std::endl;
}

void w(uint64_t id, const Algorithm& alg, const BinaryData& ikm, const BinaryData& salt, const BinaryData& info, uint64_t len, const BinaryData& res)
{
	using dog_torch::crypto::kdf::HKDF;
	HKDF hkdf(alg, salt, true, ikm);
	auto t = hkdf.derive(info, len);
    output(id, alg.fmt_string(), ikm, salt, info, len, t, res);
}


int main()
{
    auto hex = BinaryData::Type::Hex;
    std::cout << "test set from " << R"<url>(https://www.rfc-editor.org/info/rfc5869/#appendix-A)<url>" << std::endl;

    w(1, SHA2(256), BinaryData{ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", hex }, BinaryData{ "000102030405060708090a0b0c", hex }, BinaryData{ "f0f1f2f3f4f5f6f7f8f9", hex }, 42, BinaryData{ "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", hex });
    w(2, SHA2(256), BinaryData{ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", hex }, BinaryData{ "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf", hex }, BinaryData{ "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", hex }, 82, BinaryData{ "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87", hex });
    w(3, SHA2(256), BinaryData{ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", hex }, BinaryData{}, BinaryData{}, 42, BinaryData{ "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", hex });

    std::cout << "error: " << error << std::endl;
    return error || false;
}