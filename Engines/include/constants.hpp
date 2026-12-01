#pragma once

#include <string>
#include <string_view>
#include <stdexcept>
#include <unordered_set>
#include <unordered_map>
#include <array>
#include <vector>
#include <cstdint>

namespace Sections {

    // Packer section names
    inline const std::array<std::unordered_set<std::string>, 3> SECTIONS;

    // PE sections
    inline const std::unordered_map<std::string, std::string> PE_SECTIONS;

    // Go sections
    inline const std::unordered_map<std::string, std::string> GO_SECTIONS;

    // Mach-O segments
    inline const std::unordered_set<std::string> MACHO_SEGMENTS;

    // Mach-O sections
    inline const std::unordered_set<std::string> MACHO_SECTIONS;

}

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


// No suitable section
class NoSuitableSection : public BinaryErrors {
    private:
        std::string bname_;
        std::string btype_;
    public:
        NoSuitableSection(const std::string& message,const std::string& bname,const std::string& btype);
        const std::string& bname() const noexcept;
        const std::string& btype() const noexcept;
        std::string details() const;
};


// Binary parsing error
class ParseError : public BinaryErrors {
    private:
        std::string bname_;

    public:
        explicit ParseError(const std::string& binary);
        const std::string& bname() const noexcept;
};

// File isn't available(I personally hate the std::filesystem::filesystem::error) A simpler version for our program
class FileNotExist : public BinaryErrors {
    private: 
        std::string bname_;
    public:
        explicit FileNotExist(const std::string& binary);
        const std::string& bname() const noexcept;

};
// Section does not Exist
class SectionNotFound: public BinaryErrors {
    private: 
        std::string section_;
    public:
        explicit SectionNotFound(const std::string& section);
        const std::string& section() const noexcept;

};
// Improper argument
class ImproperArgument : public BinaryErrors {
    private:
        std::string context_;
        std::string req_;
        std::string val_;

    public:
        ImproperArgument(const std::string& context,const std::string& req,const std::string& val);
        const std::string& context() const noexcept ;
        const std::string& req() const noexcept;
        const std::string& val() const noexcept;
        std::string details() const;
};

template <typename Container>
auto get_random(const Container& container);
std::vector<uint8_t> generateRandomBytes(size_t length = 800);
