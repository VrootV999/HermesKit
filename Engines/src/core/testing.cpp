/*
 * Author:      VrootV999
 * GitHub:      https://github.com/VrootV999
 * Repository:  https://github.com/VrootV999/HermesKit.git
 * Copyright:   (C) 2026 VrootV999
 * License:     Apache-2.0
 */

#include <iostream>
#include <unordered_map>
#include <string>

int main(){
    std::unordered_map<std::string,std::string> test = {{"test","test"},{"test","test"}};
    for (const auto& [key, value] : test) {
        std::cout << key << " : " << value << "\n";
    }
    return 0;
}
