/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#include <LIEF/Abstract/Header.hpp>
#include <LIEF/Abstract.hpp>

#include <LIEF/COFF/Symbol.hpp>
#include <LIEF/MachO/Binary.hpp>
#include <LIEF/PE/Section.hpp>
#include <LIEF/ELF/Section.hpp>
#include <LIEF/MachO/Section.hpp>

#include <LIEF/PE/Builder.hpp>
#include <ios>
#include <iterator>
#include <memory>
#include <optional>
#include <fstream>
#include <string>
#include <algorithm>
#include <cstdlib>
#include <cstdint>
#include <vector>
#include <iostream>
#include <fstream>
#include <limits>
#include <array>
#include <variant>
#include <cctype>

#include "../../../include/core.hpp"
#include "../../../include/binary_processing.hpp"
// TODO: to be rewritten and fixed and finished
void mask_sections(const std::string& bin,std::string location,NullStr target,NullStr newname,bool evth=false){
    ProcessResult binary = process_binary(bin);
    if(!evth){
        if(target.has_value()){
            std::cout << "Target " << static_cast<std::string>(*target) << "\n";
            auto ftype = analyse_filetype(bin);
            if (ftype && ftype.value() == "MachO" || ftype.value() == "ELF"){
                bool section_exists = std::visit([&](const auto& item) -> bool {if constexpr(requires{item->has_section(target);}){return item && item->has_section(target);}else{return false;};},binary);
                if (section_exists){
                    // TODO: FIX This shit
                    Section section = std::visit([&](const auto& item) -> Section {if constexpr (requires { item->get_section(target); }) {return item->get_section(target);}else {throw FeatureUnavailable(ftype.value(), "get section");}}, binary);
                    std::visit([](const auto& section) {std::cout << "Section " << section << '\n';}, section);
                    std::visit([&](const auto& section){std::cout << "Section Found" << *target << "at\n" << "SIZE: " << section.content().size() << "\n";},section);
                }else{
                    std::cout << "Section Unavailable\n";
                    throw SectionNotFound(bin,target.value());
                }
            }else{
                //TODO: Properly address each edgecase and parse through sections
                bool found = false;
                for (const LIEF::PE::Section& sections : binary->sections){
                    if (sections.name() == target){
                        // std::visit([&](const auto& section){std::cout << "Section Found" << *target << "at\n" << "SIZE: " << section.content().size() << "\n";},section);
                        found = true;
                    }
                }
                if (!found){
                    std::cout << "No Target Section " << static_cast<std::string>(*target) << "detected \n";
                    throw SectionNotFound(bin,target.value());
                }
                //TODO: Get the section first since its not created properly here
            }
            if (section == nullptr){
                std::cout << "Invalid Section " << static_cast<std::string>(*target) <<  "\n";
            }else {
                if (newname.has_value()){
                    std::cout << "Masking " << static_cast<std::string>(*target) << "to " << static_cast<std::string>(*newname);
                    section.name = static_cast<std::string>(*newname);
                }else{
                    auto name = get_random(BinarySections::SAFE_SECTIONS);
                    std::cout << "Masking " << static_cast<std::string>(*target) << "to " << name;
                    section.name = static_cast<std::string>(*name);
                }
            };
        }else{
            std::cout << "Masking Section Name\n";
            //TODO: Properly address each edgecase and parse through sections
            for (auto section: binary->sections){
                for (auto iter : BinarySections::SECTIONS){
                    if (iter.contains(section.name)){
                        std::cout << "Maskable Section Detected: " << section.name << "@ " << section.virtual_address;
                        auto random_name = get_random(BinarySections::SAFE_SECTIONS);
                        section.name = random_name;
                        std::cout << "Masked Section name with " << random_name;
                    };
                }
            }
        };
    }else{
        for(const auto section: binary.sections){
            section.name = Binary::random_section();
        }
    };
    std::visit([&](auto &ptr){if constexpr(requires{ptr->write(&location);}) ptr->write(location);},binary);
    std::cout << "Saved as " << location << "\n";

};
void custom_section(const std::string &binary,std::string &location,NullStr &name,std::optional<std::vector<uint8_t>> &data){
    ProcessResult bin = process_binary(binary);
    std::string section_name = name.has_value() ? name.value() : Binary::random_section(std::nullopt);
    std::optional<std::string> ftype = analyse_filetype(binary);
    auto it = std::find_if(std::begin(section_parsers),std::end(section_parsers),[&ftype](const auto& entry){return entry.first == *ftype;});
    if (it == std::end(section_parsers)){
        throw UnknownBinary(binary);
    }
    if (ftype.has_value()){
        if(ftype.value() == "PE"){
            auto custom = LIEF::PE::Section(name.value());
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){if constexpr(requires{ptr->add_section(custom);}) ptr->add_section(custom);},bin);
        }else if(ftype.value() == "ELF"){
            auto custom = LIEF::ELF::Section(name.value());
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){if constexpr(requires{ptr->add(custom);}) ptr->add(custom);},bin);
        }else if(ftype.value() == "MACHO"){
            auto custom = LIEF::MachO::Section(name.value());
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){if constexpr(requires{ptr->add_section(custom);}) ptr->add_section(custom);},bin);
        }else{
            throw FeatureUnavailable("Custom Section", ftype.value());
        };
    };
    std::visit([&](auto &ptr){if constexpr(requires{ptr->write(&location);}) ptr->write(&location);},bin);
};
void binary_bloater(std::string binary,std::string location,std::optional<int> size){
    std::cout << "Bloating Binary\n";
    auto bin = process_binary(binary,true);
    auto *src = std::get_if<std::ifstream>(&bin);
    if (src == nullptr || !src->is_open()){
        throw ParseError(binary);
    }
    std::ofstream target(location,std::ios::binary); 
    if (!target.is_open()){
        throw ParseError(location);
    }
    if (!size.has_value()) {
        std::vector<uint8_t> data(static_cast<int>(*size) * 1024 * 1024);

        std::generate(data.begin(), data.end(), [] {
            return static_cast<uint8_t>(std::rand() % 256);
        });

        if (auto* stream = std::get_if<std::ifstream>(&bin)) {
            target.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));
        }
    } else {
        std::vector<uint8_t> data(12 * 1024 * 1024);

        std::generate(data.begin(), data.end(), [] {
            return static_cast<uint8_t>(std::rand() % 256);
        });

        if (auto* stream = std::get_if<std::ifstream>(&bin)) {
            target.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));
        }
    }
    target.close();
};

