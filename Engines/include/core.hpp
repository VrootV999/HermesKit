/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#pragma once
#include <string>
#include <stdexcept>
#include <unordered_set>
#include <unordered_map>
#include <fstream>
#include <vector>
#include <cstdint>
#include <optional>
#include <variant>

#include "LIEF/PE/Section.hpp"
#include "LIEF/ELF/Section.hpp"
#include "LIEF/MachO/Section.hpp"

#include "LIEF/PE/Section.hpp"
#include "LIEF/ELF/Section.hpp"
#include "LIEF/MachO/Section.hpp"

#include "LIEF/MachO/utils.hpp"
#include "LIEF/OAT/utils.hpp"
#include "LIEF/PE/utils.hpp"

#include "LIEF/ART/File.hpp"
#include "LIEF/DEX/File.hpp"
#include "LIEF/VDEX/File.hpp"

#include "LIEF/PE/Parser.hpp"
#include "LIEF/ELF/Parser.hpp"
#include "LIEF/MachO/Parser.hpp"
#include "LIEF/DEX/Parser.hpp"
#include "LIEF/VDEX/Parser.hpp"
#include "LIEF/OAT/Parser.hpp"
#include "LIEF/ART/Parser.hpp"

#include "LIEF/PE/Binary.hpp"
#include "LIEF/ELF/Binary.hpp"
#include "LIEF/MachO/Binary.hpp"
#include <LIEF/MachO/FatBinary.hpp>
#include "LIEF/OAT/Binary.hpp"

/* DataTypes  */
using NullStr = std::optional<std::string>;

using Section = std::optional<std::variant<LIEF::MachO::Section, LIEF::PE::Section, LIEF::ELF::Section>>;

using SectionsParser = Section (*)(const std::string&);

using Detector = bool(*)(const std::string&);

using ProcessResult = std::variant<
    std::unique_ptr<LIEF::ELF::Binary>,
    std::unique_ptr<LIEF::ART::File>,
    std::unique_ptr<LIEF::MachO::FatBinary>,
    std::unique_ptr<LIEF::OAT::Binary>,
    std::unique_ptr<LIEF::VDEX::File>,
    std::unique_ptr<LIEF::PE::Binary>,
    std::unique_ptr<LIEF::DEX::File>,
    std::ifstream
>;

using Parser = ProcessResult (*)(const std::string&);

static const std::pair<const char*, SectionsParser> section_parsers[4];

static const std::pair<const char*, Detector> checks[8];

static const std::pair<const char*, Parser> parsers[8];

/* Errors */
// BinaryErrors
class BinaryErrors : public std::runtime_error {
    public:
        using std::runtime_error::runtime_error;
};

// Unknown binary format
class UnknownBinary : public BinaryErrors { 
    private: 
        std::string bname_;
    public:
        explicit UnknownBinary(const std::string &binary);
        const std::string& bname() const noexcept;
};

// Feature Unavailable
class FeatureUnavailable : public BinaryErrors {
    private:
        std::string target_;
        std::string feature_;
    public:
        explicit FeatureUnavailable(const std::string &target, const std::string &feature);
        const std::string &target() const noexcept;
        const std::string &feature() const noexcept;
};

// No suitable section
class NoSuitableSection : public BinaryErrors {
    private:
        std::string bname_;
        std::string btype_;
    public:
        explicit NoSuitableSection(const std::string& bname,const std::string &btype);
        const std::string bname() const noexcept;
        const std::string btype() const noexcept;
};

// Binary parsing error
class ParseError : public BinaryErrors {
    private:
        std::string bname_;
    public:
        explicit ParseError(const std::string& binary);
        const std::string& bname() const noexcept;
};


// File does not exist (custom alternative to std::filesystem::filesystem::error)
class FileNotExist : public BinaryErrors {
    private: 
        std::string bname_;
    public:
        explicit FileNotExist(const std::string& binary);
        const std::string& bname() const noexcept;
};

// Section does not Exist
class SectionNotFound : public BinaryErrors {
    private: 
        std::string bname_;
        std::string section_;
    public:
        explicit SectionNotFound(const std::string& bname, const std::string& section);
        const std::string& section() const noexcept;
        const std::string bname() const noexcept;
};

// Improper argument
class ImproperArgument : public BinaryErrors {
    private:
        std::string context_;
        std::string req_;
        std::string val_;
    public:
        explicit ImproperArgument(const std::string& context,const std::string& req,const std::string& val);
        const std::string& context() const noexcept;
        const std::string& req() const noexcept;
        const std::string& val() const noexcept;
};

/* Functions*/
template <typename Container>
auto get_random(const Container& container);
std::vector<uint8_t> generateRandomBytes(size_t length = 800);

// Binary Related Core functions and variables
namespace Binary {
    // Packer section names
    extern const std::unordered_set<std::string> PACKER_SECTIONS;

    // PE sections
    extern const std::unordered_set<std::string> PE_SECTIONS;

    // Go sections
    extern const std::unordered_set<std::string> GO_SECTIONS;

    // Mach-O segments
    extern const std::unordered_set<std::string> MACHO_SEGMENTS;

    // Mach-O sections
    extern const std::unordered_set<std::string> MACHO_SECTIONS;

    // ELF sections
    extern const std::unordered_set<std::string> ELF_SECTIONS;

    // Aggregate Sections hashmap
    extern const std::unordered_map<std::string,std::unordered_set<std::string>> SAFE_SECTIONS;
    
    // Get random section
    std::string random_section(std::optional<std::string> type);
}
