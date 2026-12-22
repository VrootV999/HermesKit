/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#include <iterator>
#include <stdexcept>
#include <string>
#include <filesystem>
#include <string_view>
#include <unordered_set>
#include <unordered_map>
#include <random>
#include <array>
#include <iostream>
#include <vector>
#include <cctype>
#include <cstdint>
#include <optional>
#include <variant>

#include "LIEF/PE/Section.hpp"
#include "LIEF/ELF/Section.hpp"
#include "LIEF/MachO/Section.hpp"
#include "LIEF/COFF/Section.hpp"

#include "LIEF/ART/utils.hpp"
#include "LIEF/ELF/utils.hpp"
#include "LIEF/MachO/utils.hpp"
#include "LIEF/OAT/utils.hpp"
#include "LIEF/PE/utils.hpp"
#include "LIEF/DEX/utils.hpp"
#include "LIEF/VDEX/utils.hpp"
#include "LIEF/Abstract.hpp"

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

using Section = std::optional<std::variant<LIEF::MachO::Section,LIEF::PE::Section,LIEF::ELF::Section,LIEF::COFF::Section>>;

using SectionsParser =  Section (*)(const std::string&);

using Detector = bool(*)(const std::string&);

using ProcessResult = std::variant<std::unique_ptr<LIEF::ELF::Binary>,std::unique_ptr<LIEF::ART::File>,std::unique_ptr<LIEF::MachO::FatBinary>,std::unique_ptr<LIEF::OAT::Binary>,std::unique_ptr<LIEF::VDEX::File>,std::unique_ptr<LIEF::PE::Binary>,std::unique_ptr<LIEF::DEX::File>,std::ifstream>;

using Parser = ProcessResult (*)(const std::string&);

static const std::pair<const char*, SectionsParser> section_parsers[4] = {
    {"ELF",   [](const std::string& f) -> Section { return LIEF::ELF::Section(f); }},
    {"MachO", [](const std::string& f) -> Section { return LIEF::MachO::Section(f); }},
    {"PE",    [](const std::string& f) -> Section { return LIEF::PE::Section(f); }},
    {"COFF",  [](const std::string& f) -> Section { return LIEF::COFF::Section(f); }}
};

static const std::pair<const char*, Detector> checks[7] = {
    {"OAT", LIEF::OAT::is_oat},
    {"ART", LIEF::ART::is_art},
    {"ELF", LIEF::ELF::is_elf},
    {"MachO", LIEF::MachO::is_macho},
    {"VDEX", LIEF::VDEX::is_vdex},
    {"PE", LIEF::PE::is_pe},
    {"DEX", LIEF::DEX::is_dex}
};

static const std::pair<const char*, Parser> parsers[7] = {
    {"ELF",   [](const std::string& f) -> ProcessResult { return LIEF::ELF::Parser::parse(f); }},
    {"ART",   [](const std::string& f) -> ProcessResult { return LIEF::ART::Parser::parse(f); }},
    {"MachO", [](const std::string& f) -> ProcessResult { return LIEF::MachO::Parser::parse(f); }},
    {"OAT",   [](const std::string& f) -> ProcessResult { return LIEF::OAT::Parser::parse(f); }},
    {"VDEX",  [](const std::string& f) -> ProcessResult { return LIEF::VDEX::Parser::parse(f); }},
    {"PE",    [](const std::string& f) -> ProcessResult { return LIEF::PE::Parser::parse(f); }},
    {"DEX",   [](const std::string& f) -> ProcessResult { return LIEF::DEX::Parser::parse(f); }}
};

//overall section to take care of type management to make it realistic for usage
//my idea is to create an abstraction called binarysections which take all the othersections and then when we use it in future we can maek sure ew provide proper name to make it realistic for the specific type of the binary
//TODO: Fix this nonsence
//the headers doesn't match with the cpp implementation. Fix it

/* Functions*/
template <typename Container>
auto get_random(const Container& container){
    static std::mt19937 rng(std::random_device{}());
    auto it = container.begin();
    std::advance(it,std::uniform_int_distribution<size_t>(0, std::distance(container.begin(), container.end()) - 1)(rng));
    return *it;
}

std::vector<uint8_t> generateRandomBytes(size_t length = 800){
    std::vector<uint8_t> bytes(length);
    std::random_device rd;
    for (auto& byte : bytes){
        byte = static_cast<uint8_t>(rd() & 0xFF);
    }
    return bytes;
}

namespace Binary {
    // Known packer-related section names
    inline const std::unordered_set<std::string> PACKER_SECTIONS = {
        "UPX0", "UPX1", "UPX2",
        "MPRESS1", "MPRESS2",
        "ASPack", ".themida", "Themida"
    };

    inline const std::unordered_set<std::string> PE_SECTIONS = {
        ".text", ".data", ".rdata", ".bss", ".rsrc",".reloc", ".idata", ".edata", ".tls",".pdata"
    };

    // Known Go section names
    inline const std::unordered_set<std::string> GO_SECTIONS = {
        ".typelink", ".itablink", ".go.buildinfo", "CODE", "DATA", "BSS"
    };

    // Mach-O segments
    inline const std::unordered_set<std::string> MACHO_SEGMENTS = {
        "__TEXT", "__DATA", "__DATA_CONST", "__LINKEDIT",
        "__OBJC", "__AUTH", "__AUTH_CONST", "__PAGEZERO",
        "__DWARF", "__LLVM", "__RESTRICT", "__INFO_FILTER",
        "__CTF", "__UNICODE"
    };

    // Mach-O sections
    inline const std::unordered_set<std::string> MACHO_SECTIONS = {
        "__text", "__stubs", "__stub_helper", "__cstring",
        "__const", "__data", "__bss", "__common",
        "__literal4", "__literal8", "__literal16",
        "__objc_classlist", "__objc_catlist",
        "__objc_methname", "__objc_methtype",
        "__objc_selrefs", "__objc_classrefs",
        "__objc_const", "__objc_data", "__cfstring",
        "__mod_init_func", "__mod_term_func",
        "__unwind_info", "__eh_frame", "__got",
        "__la_symbol_ptr", "__nl_symbol_ptr",
        "__compact_unwind"
    };
    inline const std::unordered_set<std::string> ELF_SECTIONS = {
        ".text",".data",".bss",".rodata",".tdata",".tbss",".init",".fini",
        ".symtab",".strtab",".dynsym",".dynstr",".hash",".gnu.hash",".dynamic",".got",".got.plt",".plt",
        ".rel.text",".rela.text",".rel.dyn",".rela.dyn",".rel.plt",".rela.plt",
        ".debug_info",".debug_abbrev",".debug_line",".debug_str",".debug_loc",".debug_frame",".eh_frame",
        ".interp",".note",".comment",".gnu.version",".gnu.version_r",".gnu.version_d",".ctors",".dtors",".init_array",".fini_array"
    };

    inline const std::unordered_map<std::string,std::unordered_set<std::string>> SAFE_SECTIONS = {
            {"PE", Binary::PE_SECTIONS},
            {"GO", Binary::GO_SECTIONS},
            {"MACHO", Binary::MACHO_SECTIONS},
            {"ELF",Binary::ELF_SECTIONS}
    };

    inline std::string random_section(std::optional<std::string> type){
        static std::mt19937 rng(std::random_device{}());
        if(type.has_value()){
            std::transform(type->begin(),type->end(),type->begin(),[](unsigned char c){return std::toupper(c);});
            std::array<std::string,3> allowed = {"random","any","anything"};
            if (Binary::SAFE_SECTIONS.find(type.value()) != Binary::SAFE_SECTIONS.end()){
                auto it = Binary::SAFE_SECTIONS.at(type.value());
                return get_random(it);
            }else if(std::find()){
                ;
            }else{
                throw std::out_of_range("Key does not Exist");
            }
        }else{
            
        }
    };
}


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
        explicit UnknownBinary(const std::string &binary)
            : BinaryErrors("Binary Not supported " + binary),
                bname_(binary){}
        const std::string& bname() const noexcept{
            return bname_;
        }
};

// Feature Unavailable
class FeatureUnavailable : public BinaryErrors {
    private:
        std::string target_;
        std::string feature_;
    public:
        explicit FeatureUnavailable(const std::string &target, const std::string &feature)
            : BinaryErrors("The feature " + feature + " is unavailable for " + target),
                target_(target),
                feature_(feature){}
        const std::string &target() const noexcept{
            return target_;
        }
        const std::string &feature() const noexcept{
            return feature_;
        }
};

// No suitable section
class NoSuitableSection : public BinaryErrors {
    private:
        std::string bname_;
        std::string btype_;
    public:
        NoSuitableSection(const std::string& bname,const std::string &btype):
            BinaryErrors("No suitable section available for " + bname + btype),
            bname_(bname),
            btype_(btype){}
        const std::string bname() const noexcept{
            return bname_;
        }
        const std::string btype() const noexcept{
            return btype_;
        }
};

// Binary parsing error
class ParseError : public BinaryErrors {
    private:
        std::string bname_;

    public:
        explicit ParseError(const std::string& binary)
            : BinaryErrors("Unable to parse " + binary),
              bname_(binary) {}

        const std::string& bname() const noexcept {
            return bname_;
        }
};


// File isn't available(I personally hate the std::filesystem::filesystem::error) A simpler version for our program
class FileNotExist : public BinaryErrors {
    private: 
        std::string bname_;
    public:
        explicit FileNotExist(const std::string& binary) 
            : BinaryErrors("The file " + binary + "Does not exist"),
              bname_(binary) {}
        const std::string& bname() const noexcept {
            return bname_;
        }
};

// Section does not Exist
class SectionNotFound : public BinaryErrors {
    private: 
        std::string bname_;
        std::string section_;
    public:
        explicit SectionNotFound(const std::string& bname, const std::string& section) 
            : BinaryErrors("The section " + section + "Does not exist in the binary " + bname),
                bname_(bname),
                section_(section) {}
        const std::string& section() const noexcept {
            return section_;
        }
        const std::string bname() const noexcept{
            return bname_;
        }
};

// Improper argument
class ImproperArgument : public BinaryErrors {
    private:
        std::string context_;
        std::string req_;
        std::string val_;

    public:
        ImproperArgument(
            const std::string& context,
            const std::string& req,
            const std::string& val
        )
            : BinaryErrors(context + "Required Value: " + req + "Recieved: " + val),
              context_(context),
              req_(req),
              val_(val) {}

        const std::string& context() const noexcept {
            return context_;
        }

        const std::string& req() const noexcept {
            return req_;
        }

        const std::string& val() const noexcept {
            return val_;
        }
};



