#ifdef FRAME_CURL
#define FRAME_VERIFIED_BUMPER_TYPE 77 // synthetic fixture only
#endif
#include "scalar-component-snapshot.hpp"
#include <array>
#include <cassert>
#include <iostream>
using namespace frame_scalar;
struct Memory {
    std::array<unsigned char,8192> bytes{};
    bool changeClick=false;
    bool change=false;unsigned roots=0;
    bool read(uint64_t address,void* output,size_t size){
        if(address<4096||address-4096>bytes.size()||size>bytes.size()-(address-4096))return false;
        for(uint64_t node:{8000,8200}){
            for(auto offset:{84,116})assert(address+size<=node+offset||address>=node+offset+4);
        }
        if(changeClick&&address==4096+280&&++roots==3)put(8000+32,(uint64_t{2}<<32)|20);
        if(change&&address==4096+280&&++roots==3)put(6000+32,(uint64_t{2}<<32)|9);
        std::memcpy(output,bytes.data()+address-4096,size);return true;
    }
    template<class T>void put(uint64_t address,T value){std::memcpy(bytes.data()+address-4096,&value,sizeof(value));}
    Memory(){
        put(4096+280,uint64_t{5000});put(5000+32,uint64_t{0x100000002});put(5000+40,uint64_t{5504});
        put(5504+16,uint64_t{6000});put(6000+32,(uint64_t{2}<<32)|7);
        put(6000+40,uint64_t{7000});put(6000+48,uint64_t{21});
        const char* name="/input/capsense/pinky";
        put(6000+48,uint64_t(std::strlen(name)));
        std::memcpy(bytes.data()+7000-4096,name,std::strlen(name)+1);
        put(6000+72,uint32_t{2});put(6000+84,uint32_t{0});
    }
};
#if defined(FRAME_CURL) && defined(FRAME_SCALAR_ALL_FINGERS_BETA)
static void optionalButtons(){
    Memory m;
    auto add=[&](uint64_t node,uint64_t parent,uint64_t index,const char* name,uint32_t type){
        m.put(parent+24,node);
        m.put(node+32,(uint64_t{2}<<32)|index);
        m.put(node+40,node+128);
        m.put(node+48,uint64_t(std::strlen(name)));
        m.put(node+72,type);
        std::memcpy(m.bytes.data()+node+128-4096,name,std::strlen(name)+1);
    };
    add(6200,6000,8,frame_beta::fingerPaths[0],2);
    add(6400,6200,9,frame_beta::fingerPaths[1],2);
    add(6600,6400,10,frame_beta::fingerPaths[2],2);
    auto baseline=stableSnapshot(m,4096,2);
    assert(baseline.valid&&baseline.components.size()==4);
    auto verify=[&](Memory fixture,bool click){
        auto s=stableSnapshot(fixture,4096,2);
        assert(s.valid&&s.components==baseline.components);
        std::array<int,4> counts{};
        for(const auto& item:s.components){
            int i=frame_beta::fingerForPath(item.path);
            assert(i>=0&&!item.isBoolean&&item.units==0);
            ++counts[i];
        }
        for(int count:counts)assert(count==1);
        assert(s.optionalBooleans.size()==size_t(click));
        if(click){
            const auto& item=s.optionalBooleans.front();
            assert(item.isBoolean&&frame_beta::fingerForPath(item.path)==-1);
            assert(item.handle==((uint64_t{2}<<32)|11));
            float value;
            assert(!storedScalar(fixture,item,value));
        }
    };
    add(8000,6600,11,"/input/bumper/click",kBooleanType);
    verify(m,true);
    Memory bad=m;
    bad.changeClick=true;
    verify(bad,false);
    bad=m;bad.put(8000+48,uint64_t{1000});verify(bad,false);
    bad=m;bad.put(8000+40,UINT64_MAX);verify(bad,false);
    bad=m;bad.put(8000+128+2,char{});verify(bad,false);
    bad=m;bad.put(8000+32,(uint64_t{3}<<32)|11);
    assert(!stableSnapshot(bad,4096,2).valid); // shared tree ownership is mandatory
    add(8200,8000,12,"/input/bumper/click",kBooleanType);
    verify(m,false);
    m.put(8200+40,uint64_t{999999});
    verify(m,true);
    m.put(8200+48,uint64_t{1});
    verify(m,true);
}
#endif
int main(){
#if defined(FRAME_CURL) && defined(FRAME_SCALAR_ALL_FINGERS_BETA)
    optionalButtons();
#endif
    Memory good;auto result=stableSnapshot(good,4096,2);
    assert(result.valid&&result.components.size()==1&&result.components[0].handle==0x200000007);
    assert(result.components[0].path=="/input/capsense/pinky");
    good.put(6000+116,float{.75f});float value=0;
    assert(storedScalar(good,result.components[0],value)&&value==.75f);
    good.put(6000+116,float{2.f});assert(!storedScalar(good,result.components[0],value));
    good.put(6000+116,uint32_t{0x7fc00000});assert(!storedScalar(good,result.components[0],value));
    good.put(6000+116,float{.25f});good.put(6000+32,uint64_t{0x200000009});
    assert(!storedScalar(good,result.components[0],value));
    good=Memory{};
    Memory bad;bad.put(6000+16,uint64_t{6000});assert(!stableSnapshot(bad,4096,2).valid);
    bad=Memory{};bad.put(6000+40,uint64_t{999999});assert(!stableSnapshot(bad,4096,2).valid);
    bad=Memory{};bad.put(6000+32,uint64_t{0x300000007});assert(!stableSnapshot(bad,4096,2).valid);
    bad=Memory{};bad.put(6000+48,uint64_t{129});assert(!stableSnapshot(bad,4096,2).valid);
    bad=Memory{};bad.change=true;assert(!stableSnapshot(bad,4096,2).valid);
    bad=Memory{};bad.put(5504+16,uint64_t{0});assert(stableSnapshot(bad,4096,2).valid);
    assert(!stableSnapshot(good,4096,64).valid);
    assert(!stableSnapshot(good,UINT64_MAX,2).valid);
    std::cout<<"PASS bounded read-only component snapshot, cycle/unmapped/owner/length/change rejection\n";
}
