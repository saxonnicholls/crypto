//
//  main.cpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The command-line wallet: the offline commands, the ones that ask a network, and sending.
#include "wallet/commands.hpp"
#include "wallet/network_commands.hpp"
#include "wallet/send_commands.hpp"

int main(int argc, char** argv)
{
    snicholls::wallet::register_offline_commands();
    snicholls::wallet::register_network_commands();
    snicholls::wallet::register_send_commands();
    return snicholls::wallet::run(argc, argv);
}
