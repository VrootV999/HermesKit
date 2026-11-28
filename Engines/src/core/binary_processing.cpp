#include <memory>
#include <fstream>
#include <optional>
#include <iostream>
#include <stdexcept>
#include <variant>
#include <sys/stat.h>
#include <filesystem>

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

#include "constants.hpp"

using Detector = bool(*)(const std::string&);
//todo: write a datatype conversion function to change LIEF::Binary to its subsequent binary type using dynamic_pointer_cast so that we can do various tasks
static const std::pair<const char*, Detector> checks[7] = {
    {"OAT", LIEF::OAT::is_oat},
    {"ART", LIEF::ART::is_art},
    {"ELF", LIEF::ELF::is_elf},
    {"MachO", LIEF::MachO::is_macho},
    {"VDEX", LIEF::VDEX::is_vdex},
    {"PE", LIEF::PE::is_pe},
    {"DEX", LIEF::DEX::is_dex}
};

std::optional<std::string> analyse_filetype(const std::string &file) {
    if (!std::filesystem::exists(file)){
        throw FileNotExist(file);
    }
    for (const auto& [name,detector] : checks){
        if(detector(file)){
            return name;
        }
    }
    return std::nullopt;
}


using ProcessResult = std::variant<std::unique_ptr<LIEF::ELF::Binary>,std::unique_ptr<LIEF::ART::File>,std::unique_ptr<LIEF::MachO::FatBinary>,std::unique_ptr<LIEF::OAT::Binary>,std::unique_ptr<LIEF::VDEX::File>,std::unique_ptr<LIEF::PE::Binary>,std::unique_ptr<LIEF::DEX::File>,std::ifstream>;

using Parser = ProcessResult (*)(const std::string&);

static const std::pair<const char*, Parser> parsers[7] = {
    {"ELF",   [](const std::string& f) -> ProcessResult { return LIEF::ELF::Parser::parse(f); }},
    {"ART",   [](const std::string& f) -> ProcessResult { return LIEF::ART::Parser::parse(f); }},
    {"MachO", [](const std::string& f) -> ProcessResult { return LIEF::MachO::Parser::parse(f); }},
    {"OAT",   [](const std::string& f) -> ProcessResult { return LIEF::OAT::Parser::parse(f); }},
    {"VDEX",  [](const std::string& f) -> ProcessResult { return LIEF::VDEX::Parser::parse(f); }},
    {"PE",    [](const std::string& f) -> ProcessResult { return LIEF::PE::Parser::parse(f); }},
    {"DEX",   [](const std::string& f) -> ProcessResult { return LIEF::DEX::Parser::parse(f); }}
};

ProcessResult process_binary(std::string &file,bool specific=false){
    if (!std::filesystem::exists(file)){
        throw FileNotExist(file);
    }
    if (specific){
        std::ifstream f(file, std::ios::binary);
        ProcessResult result{std::in_place_type<std::ifstream>,file,std::ios::binary};
        if (!std::get<std::ifstream>(result).is_open()){
            throw ParseError(file);
        }
        return result;
    }

    std::optional<std::string> btype = analyse_filetype(file);
    if(btype == std::nullopt){
        throw UnknownBinary(file);
    }

    auto it = std::find_if(
        std::begin(parsers),
        std::end(parsers),
        [&btype](const auto& entry) {
        return entry.first == *btype;
    }
    );

    if (it == std::end(parsers)) {
        throw UnknownBinary(file);
    }

    ProcessResult binary = it->second(file);   

    bool failed = std::visit([](const auto& ptr) {
        using T = std::decay_t<decltype(ptr)>;

        if constexpr (std::is_same_v<T, std::ifstream>)
            return !ptr.is_open();
        else
            return !ptr;
    }, binary);

    if (failed){
        throw ParseError(file);
    };
    return binary;
}
