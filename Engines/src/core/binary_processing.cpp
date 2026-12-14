/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#include <memory>
#include <fstream>
#include <optional>
#include <iostream>
#include <stdexcept>
#include <variant>
#include <sys/stat.h>
#include <filesystem>
#include "../../include/constants.hpp"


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

ProcessResult process_binary(const std::string &file,bool specific=false){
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

    auto it = std::find_if(std::begin(parsers),std::end(parsers),[&btype](const auto& entry) {return entry.first == *btype;});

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
