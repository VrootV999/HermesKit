/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#include "binary_processing.hpp"
#include <iostream>
#include <string>

int main(){
    std::string f = "Test";

    auto filetype = analyse_filetype(f);
    if (filetype.has_value()){
        std::cout << *filetype << std::endl;
    } else {
        std::cout << "unknown filetype" << std::endl;
    }
    return 0;
}
