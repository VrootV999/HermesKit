/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#pragma once

#include <variant>
#include <memory>
#include <fstream>
#include <string>
#include <optional>
#include <LIEF/Abstract.hpp>
#include "LIEF/ART/File.hpp"
#include "LIEF/DEX/File.hpp"
#include "LIEF/VDEX/File.hpp"

#include "LIEF/PE/Binary.hpp"
#include "LIEF/ELF/Binary.hpp"
#include "LIEF/OAT/Binary.hpp"
#include "LIEF/MachO/FatBinary.hpp"

using ProcessResult = std::variant<std::unique_ptr<LIEF::ELF::Binary>,std::unique_ptr<LIEF::ART::File>,std::unique_ptr<LIEF::MachO::FatBinary>,std::unique_ptr<LIEF::OAT::Binary>,std::unique_ptr<LIEF::VDEX::File>,std::unique_ptr<LIEF::PE::Binary>,std::unique_ptr<LIEF::DEX::File>,std::ifstream>;

std::optional<std::string> analyse_filetype(const std::string &file);
ProcessResult process_binary(const std::string &file,bool specific=false);
