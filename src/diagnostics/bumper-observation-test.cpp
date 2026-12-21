// Offline 005 fixture. Only the platform calls below are simulated.
#define FRAME_CURL
#define FRAME_VERIFIED_BUMPER_TYPE 77
#define FRAME_SCALAR_ALL_FINGERS_BETA
#define FRAME_COMPAT_STRUCTURAL_AUDIT
#define FRAME_COMPAT_OBSERVATION_UI
#include "runtime-facts.hpp"
#include "../correction/frame-finger-bank.hpp"
#include "../correction/frame-observation.hpp"
#include <cassert>
#include <cstdio>
#include <functional>
#include <dlfcn.h>
#include <sys/mman.h>
#include <chrono>
#include <algorithm>

namespace fixture {
alignas(4096) uintptr_t pages[1024]{};
uintptr_t failPage=0;
unsigned writes[2]{};
bool allowBool=true;
constexpr uint64_t handle=(uint64_t{2}<<32)|11;
uint64_t bound=0;
int calls=0,samples=0;
int32_t original(void* receiver,uint64_t component,bool value,double offset){
    assert(receiver==pages&&component==handle&&offset==0.125);
    ++calls;
    return value?0:17;
}
int protect(void* address,size_t size,int flags){
    auto base=reinterpret_cast<uintptr_t>(pages);
    auto at=reinterpret_cast<uintptr_t>(address);
    assert(size==4096&&(at==base||at==base+4096));
    if(at==failPage)return -1;
    if(flags&PROT_WRITE)++writes[(at-base)/4096];
    return 0;
}
FILE* maps(){
    FILE* f=std::tmpfile();
    assert(f);
    auto at=reinterpret_cast<uintptr_t>(pages);
    std::fprintf(f,"%lx-%lx r--p\n",static_cast<unsigned long>(at),static_cast<unsigned long>(at+8192));
    std::rewind(f);
    return f;
}
int lookup(void* p,Dl_info* info){
    info->dli_fname=frame_compat_check::serverPath;
    return allowBool||p!=reinterpret_cast<void*>(&original);
}
}
#define dladdr fixture::lookup
#define dlopen(...) fixture::pages
#define mprotect fixture::protect
#define sysconf(...) 4096
#define fopen(...) fixture::maps()
#include "scalar-off-vtable-probe.hpp"
#undef fopen
#undef sysconf
#undef mprotect
#undef dlopen
#undef dladdr

extern "C" void framecurl_compensation(bool){}
extern "C" void framecurl_sample(unsigned long long,float){}
extern "C" bool framecurl_native4(){return false;}
extern "C" void framecurl_bind_bumper_click(uint32_t id,uint64_t h){
    assert(id==2);
    fixture::bound=h;
}
extern "C" uint64_t framecurl_bumper_ticket(uint64_t h){return fixture::bound==h?42:0;}
extern "C" void framecurl_bumper_click(uint64_t h,bool value,uint64_t ticket){
    assert(h==fixture::handle&&value&&ticket==42);
    ++fixture::samples;
}

static void checkRoute(){
    using namespace frame_compat_check;
    Facts f;
    f.serverProcess=f.interfaceFound=f.tableRead=f.slotsRead=f.stubRead=f.backendRead=true;
    f.censusTaken=f.censusStable=true;
    f.fingerCounts.fill(1);
    f.object=f.backend=0x50100;
    f.table=0x30000;
    f.maps={{0x10000,0x20000,0,true,false,true,true,serverPath},
            {0x30000,0x40000,0,true,false,false,true,serverPath},
            {0x50000,0x60000,0,true,true,false,true,"[heap]"}};
    f.slots={0x10000,0x10100,0x10200,0x10300};
    std::copy(stubPrefix.begin(),stubPrefix.end(),f.stub.begin());
    uint32_t jump=0x14000010;
    std::memcpy(f.stub.data()+12,&jump,4);
    auto early=f;
    early.slots[1]=0x70000;
    assert(classifyInputs(early).reason==Reason::SlotNotInServerText);
    assert(classifyInputs(f).verdict==Verdict::StructurallyCompatible);
}
int main(){
    using namespace fixture;
    using namespace frame_off_probe;
    constexpr uintptr_t scalar=0x10300;
    const auto click=reinterpret_cast<uintptr_t>(&original);
    const frame_observation::Handles hands{1,2,3,4,5,6,7,8};
    for(bool split:{false,true}){
        auto* table=pages+(split?510:0);
        table[1]=click;table[3]=scalar;
        Probe probe;
        checkRoute();
        for(unsigned attempt=0;attempt<3;++attempt){
            allowBool=attempt!=1;
            observation=frame_observation::Trial{};
            writes[0]=writes[1]=0;
            checkRoute();
            assert(probe.beginObservation(reinterpret_cast<uintptr_t>(table),scalar,1,hands,[](const char*){},click));
            assert(probe.active()&&table[3]==reinterpret_cast<uintptr_t>(&update));
            assert(probe.observingBool()==allowBool);
            assert(table[1]==(allowBool?reinterpret_cast<uintptr_t>(&updateBool):click));
            assert(writes[0]==unsigned(!split)+unsigned(allowBool)&&writes[1]==unsigned(split));
            probe.bindClicks({handle,0});
            if(allowBool){
                calls=samples=0;
                auto cb=reinterpret_cast<BooleanUpdate>(table[1]);
                assert(cb(pages,handle,true,0.125)==0);
                assert(cb(pages,handle,false,0.125)==17);
                assert(calls==2&&samples==1);
                probe.bindClicks({});
                assert(cb(pages,handle,true,0.125)==0&&samples==1);
                probe.bindClicks({handle,0});
            }else assert(!bound);
            probe.stop();
            assert(!bound&&!probe.active()&&!probe.restartRequired());
            assert(table[1]==click&&table[3]==scalar);
        }
        if(split){
            // A refused write on the optional page must leave the scalar observer working.
            failPage=reinterpret_cast<uintptr_t>(pages);
            observation=frame_observation::Trial{};
            assert(probe.beginObservation(reinterpret_cast<uintptr_t>(table),scalar,1,hands,[](const char*){},click));
            assert(probe.active()&&!probe.observingBool()&&table[1]==click);
            probe.stop();
            assert(!probe.restartRequired()&&table[3]==scalar);
            failPage=0;
            observation=frame_observation::Trial{};
            assert(probe.beginObservation(reinterpret_cast<uintptr_t>(table),scalar,1,hands,[](const char*){},click));
            probe.bindClicks({handle,0});
            failPage=reinterpret_cast<uintptr_t>(pages);
            probe.stop();
            assert(!bound&&probe.restartRequired()&&table[3]==scalar);
            assert(!probe.beginObservation(reinterpret_cast<uintptr_t>(table),scalar,1,hands,[](const char*){},click));
        }
    }
    std::puts("PASS 005 classification, dual observation, forwarding, degraded mode and bounded restore");
}
