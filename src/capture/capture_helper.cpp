#include "capture/capture_channel.h"

using namespace std;

int main(int argc, char* argv[])
{
    if (argc != 3)
        return 2;
    return send_capture(argv[1], argv[2]) ? 0 : 1;
}
