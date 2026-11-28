#include <LIEF/ELF.hpp>

int main(){
    std::unique_ptr<LIEF::ELF::Binary> elf = LIEF::ELF::Parser::parse("/bin/ls");
    return 0;
}
