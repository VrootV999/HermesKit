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
#include <array>
#include <variant>

#include "../../../include/core.hpp"
#include "../../../include/binary_processing.hpp"

// TODO: to be refactored and fix some hidden bugs
void mask_sections(const std::string& bin,std::string location,NullStr target,NullStr newname,bool evth=false){
    ProcessResult binary = process_binary(bin);
    auto ftype = analyse_filetype(bin);
    std::optional<std::string> sec_type = ftype.has_value() ? std::optional<std::string>(ftype.value()) : std::optional<std::string>(std::nullopt);
    if(!evth){
        if(target.has_value()){
            std::cout << "Target " << static_cast<std::string>(*target) << "\n";
            if (ftype && (ftype.value() == "MachO" || ftype.value() == "ELF")){
                bool section_exists = std::visit([&](const auto& item) -> bool {
                    if constexpr(requires{item->has_section(target);}){
                        return item && item->has_section(target);
                    }else{
                        return false;
                    };
                },binary);
                if (section_exists){
                    Section section = std::visit([&](const auto& item) -> Section {
                        if constexpr (requires { item->get_section(target); }){
                            return item->get_section(target);
                        }else {
                            throw FeatureUnavailable(ftype.value(), "get section");}
                    }, binary);
                    std::visit([](const auto& s){
                        std::cout << "Section " << s.name() << " @ " << s.virtual_address() << '\n';
                    }, *section);
                    std::visit([&](const auto& s) {
                            std::cout << "Section Found " << *target << " at\n"<< "SIZE: " << s.content().size() << "\n";
                    }, *section);
                    if (newname.has_value()){
                        std::cout << "Masking " << static_cast<std::string>(*target) << "to " << static_cast<std::string>(*newname);
                        std::visit([&](auto& s) {
                            if constexpr (requires { s.name(static_cast<std::string>(*newname)); }){
                                s.name(static_cast<std::string>(*newname));
                            }else if constexpr (requires { s.name = static_cast<std::string>(*newname); }){
                                s.name = static_cast<std::string>(*newname);}
                        }, *section);
                    }else{
                        auto name = Binary::random_section(sec_type);
                        std::cout << "Masking " << static_cast<std::string>(*target) << "to " << name;
                        std::visit([&](auto& s){
                            if constexpr (requires { s.name = name; }){
                                s.name = name;
                            }
                        }, *section);
                    }
                }else{
                    std::cout << "Section Unavailable\n";
                    throw SectionNotFound(bin,target.value());
                }
            }else{
                //TODO: Properly address each edgecase and parse through sections
                bool found = false;
                auto* pe_ptr = std::get_if<std::unique_ptr<LIEF::PE::Binary>>(&binary);
                LIEF::PE::Section* section = nullptr;
                if (pe_ptr && *pe_ptr){
                    for (LIEF::PE::Section& sections : (*pe_ptr)->sections()){
                        if (sections.name() == target){
                            section = &sections;
                            found = true;
                            break;
                        }
                    }
                }
                if (!found){
                    std::cout << "No Target Section " << static_cast<std::string>(*target) << "detected \n";
                    throw SectionNotFound(bin,target.value());
                }
                if (section == nullptr){
                    std::cout << "Invalid Section " << static_cast<std::string>(*target) <<  "\n";
                }else {
                    if (newname.has_value()){
                        std::cout << "Masking " << static_cast<std::string>(*target) << "to " << static_cast<std::string>(*newname);
                        section->name(static_cast<std::string>(*newname));
                    }else{
                        auto name = Binary::random_section(sec_type);
                        std::cout << "Masking " << static_cast<std::string>(*target) << "to " << name;
                        section->name(name);
                    }
                };
            }
        }else{
            std::cout << "Masking Section Name\n";
            //TODO: Properly address each edgecase and parse through sections
            std::visit([&](auto& item){
                if constexpr (requires { item->sections(); }){
                    if (item){
                        for (auto& section: item->sections()){
                            for (const auto& iter : Binary::PACKER_SECTIONS){
                                if (section.name().find(iter) != std::string::npos){
                                    std::cout << "Maskable Section Detected: " << section.name() << "@ " << section.virtual_address();
                                    auto random_name = Binary::random_section(sec_type);
                                    if constexpr (requires { section.name(random_name); }){
                                        section.name(random_name);
                                    }else if constexpr (requires { section.name = random_name; }){
                                        section.name = random_name;
                                    }
                                    std::cout << "Masked Section name with " << random_name;
                                };
                            }
                        }
                    }
                }
            }, binary);
        };
    }else{
        std::visit([&](auto& item){
            if constexpr (requires { item->sections(); }){
                if (item){
                    for(auto& section: item->sections()){
                        auto random_name = Binary::random_section(sec_type);
                        if constexpr (requires { section.name(random_name); }){
                            section.name(random_name);
                        }else if constexpr (requires { section.name = random_name; }){
                            section.name = random_name;
                        }
                    }
                }
            }
        }, binary);
    };
    std::visit([&](auto &ptr){if constexpr(requires{ptr->write(&location);}) ptr->write(location);},binary);
    std::cout << "Saved as " << location << "\n";
};

void custom_section(const std::string &binary,std::string &location,NullStr &name,std::optional<std::vector<uint8_t>> &data){
    ProcessResult bin = process_binary(binary);
    std::optional<std::string> ftype = analyse_filetype(binary);
    if (!ftype.has_value()){
        throw UnknownBinary(binary);
    }
    std::string section_name = name.has_value() ? name.value() : Binary::random_section(ftype);
    auto it = std::find_if(std::begin(section_parsers),std::end(section_parsers),[&ftype](const auto& entry){return entry.first == *ftype;});
    if (it == std::end(section_parsers)){
        throw UnknownBinary(binary);
    }
    if (ftype.has_value()){
        if(ftype.value() == "PE"){
            auto custom = LIEF::PE::Section(section_name);
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){
                if constexpr(requires{ptr->add_section(custom);}){
                    ptr->add_section(custom);
                }
            },bin);
        }else if(ftype.value() == "ELF"){
            auto custom = LIEF::ELF::Section(section_name);
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){
                if constexpr(requires{ptr->add(custom);}){
                    ptr->add(custom);
                }
            },bin);
        }else if(ftype.value() == "MACHO"){
            auto custom = LIEF::MachO::Section(section_name);
            custom.content((data.has_value()) ? data.value() : generateRandomBytes());
            std::visit([&](auto &ptr){
                if constexpr(requires{ptr->add_section(custom);}){ 
                    ptr->add_section(custom);
                }
            },bin);
        }else{
            throw FeatureUnavailable("Custom Section", ftype.value());
        };
    }else{
        throw UnknownBinary(binary);
    }
    std::visit([&](auto &ptr){
        if constexpr(requires{ptr->write(&location);}){
            ptr->write(&location);
        }
    },bin);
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
    if (size.has_value()) {
        std::vector<uint8_t> data(static_cast<size_t>(*size) * 1024 * 1024);
        std::generate(data.begin(), data.end(), [] { return static_cast<uint8_t>(std::rand() % 256); });
        if (auto* stream = std::get_if<std::ifstream>(&bin)) {
            target.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        }
    } else {
        std::vector<uint8_t> data(12 * 1024 * 1024);
        std::generate(data.begin(), data.end(), [] { return static_cast<uint8_t>(std::rand() % 256); });
        if (auto* stream = std::get_if<std::ifstream>(&bin)) {
            target.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        }
    }
    target.close();
};
