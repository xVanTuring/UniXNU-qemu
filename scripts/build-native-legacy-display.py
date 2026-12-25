#!/usr/bin/env python3
"""Bind an owned concrete backend to the unchanged original Legacy lifecycle.

build-native-legacy-display.py of UniXNU-sheng, reduced to the display, the key store and the HID input:
NativeLegacyDisplay, this board's LegacyDisplayProbe.cpp, NativeGOPPresenter, sheng's KeyStoreProbe.cpp and
NativeKeyStoreEvents, sheng's HidInputProbe.cpp and NativeHidInput, and this board's TouchState.cpp (the finger set
that sheng's touch panel probe would define), VirtioInput.cpp (QEMU's VirtIO tablet and keyboard) and SharedWindow.cpp
(the memory window shared with the Mac). The original-class checks and bindings are unchanged. Its inputs come
from build-display-abi.py (the reference candidate and the observation of the original class); UniXNU's
build-sheng-hid-input.py gets the kernel step's kernel as its reference candidate, which carries the same original
IOHIDFamily as every kernel of this IPSW.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'build/native-legacy-display';OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'kits/XnuPrelink'))
from kernel_target import TRIPLE
from native_prelink import macho,backed_offset,exports
def run(cmd,**kw):return subprocess.check_output([str(x) for x in cmd],timeout=90,**kw)
def require(v,why):
    if not v:raise SystemExit(why)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
print(run(['python3',ROOT/'scripts/audit-mobile-graphics-legacy.py'],text=True),end='')
audit=json.loads((ROOT/'build/display-analysis/mobile-graphics-legacy-abi.json').read_text())
pure=audit['abstract_slots'];methods=audit['methods']
header='''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opaque ABI storage for the exact original class, not source-level access
// to its private fields. The actual original metadata supplies its full
// Framebuffer/Service/IOService ancestry. Only qualified base prototypes may
// be called from source; opaque entries are original dispatch targets only.
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
struct OriginalLegacySwapRequest;
// Original state request (skip/requested and skip/powered word pairs, then the changed flag) taken by the state setter.
struct OriginalLegacyStateRequest {uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];};
// Original field offsets: vsync client queue in the display; rectangles, layer masks (updated, disabled, background),
// options, dimensions and surfaces in a swap request.
static constexpr unsigned kLegacyVsyncClients=5592;
static constexpr unsigned kRequestRect0=17,kRequestRect1=81,kRequestMasks=792,kRequestOptions=804,kRequestDims=816,kRequestSurfaces=2624;
// Backend leaves: pure original slots the owned backend implements only as guards.
#define NATIVE_LEGACY_LEAVES(LEAF) LEAF(211) LEAF(245) LEAF(246) LEAF(306) LEAF(307) LEAF(338) LEAF(345)
class IOMobileFramebufferLegacy : public IOService {
 OSDeclareAbstractStructors(IOMobileFramebufferLegacy)
 unsigned char originalPrivate[0x18a0-sizeof(IOService)];
public:
 // Both fields are qualified by the complete original slot-249 getter.
 // This modifies this object's own mode state, never a vtable or executable.
 void installBootDimensions(uint32_t width,uint32_t height) {
  *reinterpret_cast<uint32_t *>(reinterpret_cast<unsigned char *>(this)+5808)=width;
  *reinterpret_cast<uint32_t *>(reinterpret_cast<unsigned char *>(this)+5812)=height;
 }
 const OriginalLegacySwapRequest *pendingSwapRequest() const {
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+5480,sizeof(request));return request;
 }
 // The request queued behind this one: the next pointer of the tail queue below.
 const OriginalLegacySwapRequest *queuedAfter(const OriginalLegacySwapRequest *request) const {
  if(!request)return nullptr;
  const OriginalLegacySwapRequest *next=nullptr;
  memcpy(&next,reinterpret_cast<const unsigned char *>(request)+2960,sizeof(next));return next;
 }
 // The real normal scanout backend removes its pending head before calling
 // slot 295. Slot 312 is a discard path (terminal state 8), not presentation.
 // The queue is a tail queue (head at +5480, tail pointer at +5488, each request's next at +2960 and previous-link at +2968): taking the head
 // moves the next request, if a client already queued one behind it (int-132: swap 3 arrived during swap 2's GPU copy and the old
 // single-entry form refused to retire swap 2, so every wait on it stayed busy), up to the head. The original queue's reference
 // moves to the current-swap slot for the original completion body.
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+5472,8);memcpy(&head,self+5480,8);memcpy(&tail,self+5488,8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+2960,8);memcpy(&previous,bytes+2968,8);
  if(previous!=self+5480)return false;
  if(next) {
   const void *link=self+5480;
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+2968,&link,8);
  } else if(tail!=bytes+2960)return false;
  memcpy(self+5472,&request,8);
  if(next) {memcpy(self+5480,&next,8);}
  else {const void *empty=nullptr,*emptyTail=self+5480;memcpy(self+5480,&empty,8);memcpy(self+5488,&emptyTail,8);}
  return true;
 }
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 void systemWillShutdown(IOOptionBits) override;
 IOService *probe(IOService *,SInt32 *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
'''
for i in range(168,358):
    if i==184:header+=' virtual bool isMainDisplay();\n'
    elif i==188:header+=' virtual IOReturn getDotPitch(uint32_t *);\n'
    elif i==213:header+=' virtual IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *,uint32_t *)=0;\n'
    elif i==249:header+=' virtual void getDisplayDimensions(uint32_t *,uint32_t *);\n'
    elif i==290:header+=' virtual void kickSwapQueue();\n'
    elif i==296:header+=' virtual bool validateSwap(const OriginalLegacySwapRequest *);\n'
    elif i==354:header+=' virtual int applyStateRequest(OriginalLegacyStateRequest *,bool);\n'
    elif i==301:header+=' virtual bool getRefreshAttributes(uint64_t *,bool);\n'
    elif i==295:header+=' virtual void completeCurrentSwap();\n'
    elif i==337:header+=' virtual IOReturn collectCompletionReports(uint32_t,void *,uint32_t *,uint32_t)=0;\n'
    elif i==288:header+=' virtual bool startHardware();\n'
    elif i in pure:header+=f' virtual __attribute__((noreturn)) void opaque{i}()=0;\n'
    else:header+=f' virtual __attribute__((deprecated("Unclassified ABI: never call from source"))) void opaque{i}();\n'
header+='};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)==0x18a0,"Actual original instance extent");\n'
(OUT/'OriginalLegacyFramebufferABI.h').write_text(header)
print(run(['python3',ROOT/'scripts/build-arm-driver.py','NativeLegacyDisplay'],text=True),end='')
obj=OUT/'NativeLegacyDisplay.o';raw=obj.read_bytes();image=macho(raw)
st=next(p for c,p,_ in image['commands'] if c==2);sy,count,strings,_=struct.unpack_from('<4I',raw,st+8);symbols=[]
for i in range(count):
    ix,kind,section,_,va=struct.unpack_from('<IBBHQ',raw,sy+i*16)
    symbols.append((raw[strings+ix:raw.index(b'\0',strings+ix)].decode(),va,kind))
vtable=next(va for name,va,_ in symbols if name=='__ZTV19NativeLegacyDisplay');relocations={}
for segment in image['segments']:
    for sec in segment['sections']:
        if sec['va']<=vtable<sec['va']+sec['size']:
            ro,rc=struct.unpack_from('<2I',raw,sec['command_offset']+56)
            for i in range(rc):
                offset,bits=struct.unpack_from('<2I',raw,ro+i*8)
                if bits>>27&1 and bits>>28==0 and bits>>25&3==3:relocations[sec['va']+offset]=symbols[bits&0xffffff][0]
compiled=[relocations.get(vtable+16+i*8) for i in range(358)]
require(all(compiled) and vtable+16+358*8 not in relocations,'Exact owned 358-entry vtable')
candidate=ROOT/'build/xnu-prelink/native-owner-mobile-graphics-candidate.macho'
if not candidate.exists():  # pruned: same fallback as scripts/audit-mobile-graphics-legacy.py (identical original family executable)
    later=sorted((ROOT/'build/xnu-prelink').glob('native-owner-ufs-cpu-desktop-*-candidate.macho'),key=lambda f:f.stat().st_mtime)
    require(later,'No reference candidate available');candidate=later[-1]
old=candidate.read_bytes();old_image=macho(old)
names={n:v for v,group in exports(old,old_image).items() for n in group}
def read(va,n):
    at=backed_offset(old_image['segments'],va,n,len(old));return old[at:at+n]
bindings={'__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass':0xfffffff0057865cc,
          '__ZN25IOMobileFramebufferLegacyD2Ev':0xfffffff005786618,
          '__ZN25IOMobileFramebufferLegacy10gMetaClassE':0xfffffff006b35940,
          '__ZTV25IOMobileFramebufferLegacy':int(audit['legacy_vptr'],16)-16}
# Slot 44 is IORegistryEntry::setProperties in the kernel's own IOService table, so its prototype is the kernel's in every subclass.
# The original class has an implementation of its own there, which the owned one calls through the original table (-fapple-kext).
require(struct.unpack('<Q',read(names['__ZTV9IOService']+16+44*8,8))[0]==names['__ZN15IORegistryEntry13setPropertiesEP8OSObject'],
        'Slot 44 is setProperties')
owned=[];native=[]
for i,name in enumerate(compiled):
    expected=int(methods[i]['address'],16)
    if name.startswith(('__ZN19NativeLegacyDisplay','__ZNK19NativeLegacyDisplay')):
        owned.append(i);require(i in (0,1,7,14,44,84,86,87,141,155,184,188,288,290,296,301) or i in pure,'Only qualified own methods and guarded leaves override')
    elif '25IOMobileFramebufferLegacy' in name:
        require(i not in pure,'No unresolved original abstract backend target');bindings[name]=expected
    else:
        require(i<168 and names.get(name)==expected,'Actual inherited native base symbol '+str(i));native.append(i)
require(owned==sorted([0,1,7,14,44,84,86,87,141,155,184,188,288,290,296,301]+pure),'Exact owned method set')
undefined={n for n,_,k in symbols if k==1 and 'IOMobileFramebufferLegacy' in n}
require(undefined==set(bindings),'All and only actual original-class imports qualified')
# Exact original IOSurface getters, independently observed through the real
# original swap request. These aliases call original code; no object layout
# is substituted and no original method/vtable is patched.
for name,address,field,wide in [
    ('descriptor',0xfffffff004b9ead0,48,True),('width',0xfffffff004b9ebbc,88,True),
    ('height',0xfffffff004b9ebc4,96,True),('stride',0xfffffff004b9ebd4,104,True),
    ('allocation',0xfffffff004b9ebfc,144,True),('format',0xfffffff004b9ebac,128,False),
    ('planes',0xfffffff004b9ebf4,152,False)]:
    expected=(0xf9400000 if wide else 0xb9400000)|((field//(8 if wide else 4))<<10)
    require(read(address,8)==struct.pack('<2I',expected,0xd65f03c0),'Exact original surface getter '+name)
    bindings['_native_legacy_surface_'+name]=address
# The original display-refresh notification sender (self, timestamp, continuous host time, frame interval): it sends the six-word
# vsync message (type 5) to every client entry queued at +5592, the tail queue that selector 72's registration (slot 208) fills at
# +5512 + type*16. The platform subclass that normally calls it on each panel vblank is not part of this port.
require(read(0xfffffff005796720,16)==bytes.fromhex('ff0302d1fd7b07a9fdc30191a0831ff8') and
        read(0xfffffff005796830,4)==bytes.fromhex('08ed4af9') and
        read(0xfffffff00579685c,16)==bytes.fromhex('e2230091c3008052240080521684ff97') and
        read(0xfffffff005795fbc,4)==bytes.fromhex('0ab182d2'),
        'Original vsync sender, its +5592 queue and six-word drop-allowed async send')
bindings['_native_legacy_vsync_notify']=0xfffffff005796720
# Slot 301 fills the six refresh words that setDisplayRefreshProperties publishes as IOMFBDisplayRefresh (minimum interval, its mach
# time, maximum interval, its mach time, step, its mach time; intervals in 32.32 seconds): the generic body fixes the minimum at
# 0x04444444 (1/60 s), and the render server paces its display timer by it.
require(int(methods[301]['address'],16)==0xfffffff00579ea5c and read(0xfffffff00579ea68,8)==bytes.fromhex('888888d28888a0f2') and
        read(0xfffffff00579ec54,4)==bytes.fromhex('08b544f9'),
        'Original slot-301 refresh words with the 1/60 s minimum, called by setDisplayRefreshProperties')
# setDisplayRefreshProperties itself (self): fills the six words through slot 301 and publishes them as IOMFBDisplayRefresh. Nothing in
# the family calls it (the platform subclass does), so without it the render server falls back to its own 1/60 s heartbeat.
require(read(0xfffffff00579ebb8,16)==bytes.fromhex('ff0302d1fd7b07a9fdc30191a0031ff8') and
        read(0xfffffff00579ed54,16)==bytes.fromhex('086540f90173ff90218c0c9100013fd6'),
        'Original setDisplayRefreshProperties publishing IOMFBDisplayRefresh through setProperty')
bindings['_native_legacy_set_refresh_properties']=0xfffffff00579ebb8
# Both protected destructors/constructors must follow the exact original chain.
def branch(pc):
    word=struct.unpack('<I',read(pc,4))[0];require(word&0xfc000000==0x94000000,'Actual protected base call')
    value=word&0x3ffffff;return pc+4*(value-(1<<26) if value&(1<<25) else value)
require(branch(0xfffffff0057865fc)==0xfffffff00577b510 and branch(0xfffffff005786630)==0xfffffff00577b55c,
        'Original protected Legacy C2/D2 really call their original Service bases')
# Actual caller passes only self at slot 288 and tests bit zero of w0.
require(read(0xfffffff005787ef8,16)==bytes.fromhex('080040f9088144f900013fd6e0000037'),
        'Original bool start_hardware() call and result check')
getter=int(methods[249]['address'],16)
for offset,field in [(0x30,5808),(0x58,5812)]:
    require(struct.unpack('<I',read(getter+offset,4))[0]==0xb9400000|((field//4)<<10)|(8<<5)|8,
            'Actual original width/height getter fields')
require(int(methods[295]['address'],16)==0xfffffff005795b88 and
        read(0xfffffff005795b98,16)==bytes.fromhex('e00740f9280080520101001272d3ff97'),
        'Actual original slot-295 passes true to the normal current completion body')
require(read(0xfffffff00578aa7c,24)==bytes.fromhex('080040f9084545f9030080d2e20303aa0400805200013fd6'),
        'Original completion calls optional report slot 337 with null outputs and zero limit')
require(read(0xfffffff005777e9c,16)==bytes.fromhex('080040f908e142f900013fd6c0000036'),
        'Original isMainDisplay dispatch uses only self and tests boolean bit zero')
asm=OUT/'original-bindings.S';asm.write_text(''.join(f'.globl {name}\n.set {name}, {va:#x}\n' for name,va in sorted(bindings.items())))
sdk=run(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()
run(['xcrun','clang','-target',TRIPLE,'-isysroot',sdk,'-c',asm,'-o',OUT/'original-bindings.o'])
llvm=Path(run(['brew','--prefix','llvm'],text=True).strip())/'bin';late=OUT/'NativeLegacyDisplay.late.o'
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_NativeLegacyDisplay.cpp',obj,late])
def code(data,info):
    sec=next(s for g in info['segments'] for s in g['sections'] if s['name']=='__text');return data[sec['fileoff']:sec['fileoff']+sec['size']]
require(code(raw,image)==code(late.read_bytes(),macho(late.read_bytes())),'Only owned initializer section registration changes')
r=json.loads((ROOT/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
cmd=[];args=r['arguments'];i=0;source=ROOT/'kits/qemu/LegacyDisplayProbe.cpp'
while i<len(args):
    value=args[i]
    if value==r['file']:cmd.append(str(source))
    elif value=='-o':cmd+=['-o',str(OUT/'LegacyDisplayProbe.o')];i+=1
    elif value=='-Xclang' and args[i+1].startswith('-W'):i+=1
    elif not value.startswith('-W'):cmd.append(value)
    i+=1
cmd+=['-Wall','-Wextra','-Werror','-Wno-unused-parameter','-Wno-unnecessary-virtual-specifier','-Wno-c99-designator','-Wno-reorder-init-list',
      '-Wno-deprecated-enum-enum-conversion','-I',str(ROOT/'.cache/xnu-work/osfmk')]
run(cmd,cwd=r['directory'])
keystore_source=ROOT/'kits/qemu/KeyStoreProbe.cpp'
keystore_obj=OUT/'KeyStoreProbe.o'
keystore_cmd=[str(keystore_source) if str(arg)==str(source) else str(keystore_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd]
run(keystore_cmd,cwd=r['directory'])
hid_source=ROOT/'kits/qemu/HidInputProbe.cpp'
hid_obj=OUT/'HidInputProbe.o'
run([str(hid_source) if str(arg)==str(source) else str(hid_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
touch_source=ROOT/'kits/qemu/TouchState.cpp'
touch_obj=OUT/'TouchState.o'
run([str(touch_source) if str(arg)==str(source) else str(touch_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
virtio_input_source=ROOT/'kits/qemu/VirtioInput.cpp'
virtio_input_obj=OUT/'VirtioInput.o'
run([str(virtio_input_source) if str(arg)==str(source) else str(virtio_input_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
# Where the Data volume keeps its changes (package/DataStore.cpp): functions only, no class.
data_store_source=ROOT/'kits/qemu/DataStore.cpp';data_store_obj=OUT/'DataStore.o'
run([str(data_store_source) if str(arg)==str(source) else str(data_store_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
# The network card's registry classes are staged like the accelerator's: VirtioNet.cpp runs their initializer when it publishes them.
virtio_net_source=ROOT/'kits/qemu/VirtioNet.cpp'
virtio_net_obj=OUT/'VirtioNet.o';virtio_net_late=OUT/'VirtioNet.late.o'
run([str(virtio_net_source) if str(arg)==str(source) else str(virtio_net_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_VirtioNet.cpp',virtio_net_obj,virtio_net_late])
require(code(virtio_net_obj.read_bytes(),macho(virtio_net_obj.read_bytes()))==code(virtio_net_late.read_bytes(),macho(virtio_net_late.read_bytes())),
        'Owned network instructions unchanged by late init staging')
# The battery (package/Battery.cpp), its class staged in the same way.
battery_source=ROOT/'kits/qemu/Battery.cpp'
battery_obj=OUT/'Battery.o';battery_late=OUT/'Battery.late.o'
run([str(battery_source) if str(arg)==str(source) else str(battery_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_Battery.cpp',battery_obj,battery_late])
require(code(battery_obj.read_bytes(),macho(battery_obj.read_bytes()))==code(battery_late.read_bytes(),macho(battery_late.read_bytes())),
        'Owned battery instructions unchanged by late init staging')
shared_window_source=ROOT/'kits/qemu/SharedWindow.cpp'
shared_window_obj=OUT/'SharedWindow.o'
run([str(shared_window_source) if str(arg)==str(source) else str(shared_window_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
clock_source=ROOT/'kits/qemu/Clock.cpp'
clock_obj=OUT/'Clock.o'
run([str(clock_source) if str(arg)==str(source) else str(clock_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
# The Metal accelerator (package/QemuMetal): its classes derive from the original IOAcceleratorES, bound to the audited original
# constructor, destructor and metaclass as sheng's (build-native-adreno-accelerator.py), and their static initializer is staged for
# QemuMetalPublish.cpp, which runs it once IOGPUFamily has loaded.
metal_publish_source=ROOT/'kits/qemu/QemuMetal/QemuMetalPublish.cpp'
metal_publish_obj=OUT/'QemuMetalPublish.o'
run([str(metal_publish_source) if str(arg)==str(source) else str(metal_publish_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd],cwd=r['directory'])
accelerator_source=ROOT/'kits/qemu/QemuMetal/QemuMetalAccelerator.cpp'
accelerator_obj=OUT/'QemuMetalAccelerator.o';accelerator_late=OUT/'QemuMetalAccelerator.late.o'
run([str(accelerator_source) if str(arg)==str(source) else str(accelerator_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd]
    +['-I',str(ROOT/'drivers/QemuMetalFrontend')],cwd=r['directory'])
base_abi=json.loads((ROOT/'scripts/data/ioaccelerator-base-abi.json').read_text())
require(not base_abi['operational_overrides'] and base_abi['instance_bytes']==136 and base_abi['virtual_entries']==168,
        'The audited original IOAcceleratorES: 136 bytes, 168 entries, no operational overrides')
accelerator_bindings={'__ZN15IOAcceleratorESC2EPK11OSMetaClass':int(base_abi['protected_compatible_constructor_aliases'][0],16),
                      '__ZN15IOAcceleratorESD2Ev':int(base_abi['nondeleting_destructor'],16),
                      '__ZN15IOAcceleratorES10gMetaClassE':int(base_abi['metaclass'],16)}
def undefined_symbols(data):
    table=next(p for c,p,_ in macho(data)['commands'] if c==2);at,count,strings,_=struct.unpack_from('<4I',data,table+8);names=set()
    for k in range(count):
        ix,kind,_,_,_=struct.unpack_from('<IBBHQ',data,at+k*16)
        if kind==1:names.add(data[strings+ix:data.index(b'\0',strings+ix)].decode())
    return names
accelerator_imports={name for name in undefined_symbols(accelerator_obj.read_bytes()) if 'IOAcceleratorES' in name}
require(accelerator_imports<=set(accelerator_bindings),'Only the audited original IOAcceleratorES imports')
accelerator_asm=OUT/'accelerator-bindings.S'
accelerator_asm.write_text(''.join(f'.globl {n}\n.set {n}, {a:#x}\n' for n,a in sorted(accelerator_bindings.items()) if n in accelerator_imports))
run(['xcrun','clang','-target',TRIPLE,'-isysroot',sdk,'-c',accelerator_asm,'-o',OUT/'accelerator-bindings.o'])
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_QemuMetalAccelerator.cpp',
     accelerator_obj,accelerator_late])
require(code(accelerator_obj.read_bytes(),macho(accelerator_obj.read_bytes()))==code(accelerator_late.read_bytes(),macho(accelerator_late.read_bytes())),
        'Owned accelerator instructions unchanged by late init staging')
# The speaker and the microphone (package/Sound.cpp) of UniXNU's NativeIOA2Audio. Its declaration of the original IOAudio2Device is of
# iPadOS 27.0.1; the class has the same size and the same 197 functions in 21H461, so only the addresses are taken from here.
audio=ROOT/'drivers/NativeIOA2Audio';audio_table=0xfffffff005dfc468;audio_code=(0xfffffff004f7b000,0xfffffff004f7f2d4)
audio_slots=struct.unpack('<198Q',read(audio_table,198*8))
audio_overrides={0x70:'4freeEv',0xa8:'4initEP12OSDictionary',0x160:'13setPropertiesEP8OSObject',
    0x288:'15configureReportEP19IOReportChannelListjPvS2_',0x290:'12updateReportEP19IOReportChannelListjPvS2_',0x2b0:'5startEP9IOService',
    0x2b8:'4stopEP9IOService',0x460:'13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient'}
audio_methods=dict(zip(range(0x540,0x628,8),['K17isIOEngineRunningEv','13startIOEngineEv','12stopIOEngineEv','22startIOEngineWithFlagsEjPy',
    '21stopIOEngineWithFlagsEjPy','12_ioa2Slot568Eyyyyyy','K17getIOEngineStatusEv','12_ioa2Slot578Ejjj','12_ioa2Slot580Ejj',
    '12_ioa2Slot588Eyyyyyy','12_ioa2Slot590EP24IOAudio2DeviceUserClient','24registerNotificationPortEP8ipc_portjj',
    '22sendSingleNotificationEjjjjyy','21sendMultiNotificationEjPK20IOAudio2Notification','19clientMemoryForTypeEjPjPP18IOMemoryDescriptor',
    '15setControlValueEjjPj','20setMultiControlValueEPjS0_yPy','20moveBlockControlDataEjjj','19requestConfigChangeEjjyy',
    '18handleConfigChangeEP20IOAudio2Notificationy','12_ioa2Slot5e0EPvy','25requestStreamFormatChangeEjP14IOAudio2Formaty',
    '15setStreamActiveEjj','12exchangeDataEjjj','20setClientDescriptionEyx','20getIOBufferForStreamEjPjPP18IOMemoryDescriptor',
    '20getDataExchangeBlockEjPjPP18IOMemoryDescriptor','21getBlockControlBufferEjPjPP18IOMemoryDescriptor','19performConfigChangeEP20IOAudio2Notification']))
require(audio_slots[197]==0 and [8*i for i in range(168,197) if audio_code[0]<=audio_slots[i]<audio_code[1]]==list(audio_methods),
        'The original IOAudio2Device: 197 functions, 29 of its own behind those of IOService')
require([8*i for i in range(168) if audio_code[0]<=audio_slots[i]<audio_code[1]]==[0,8,0x38,*audio_overrides],'Its overrides of IOService')
audio_bindings={'__ZN'+('K' if n.startswith('K') else '')+'14IOAudio2Device'+n.removeprefix('K'):audio_slots[at//8]
                for at,n in {**audio_overrides,**audio_methods}.items()}
audio_bindings|={'__ZN14IOAudio2DeviceC2EPK11OSMetaClass':0xfffffff004f7c88c,'__ZN14IOAudio2DeviceD2Ev':0xfffffff004f7c8cc}
require(read(0xfffffff004f7c88c,8)==bytes.fromhex('fd7bbfa9fd030091') and
        read(0xfffffff004f7c898,20)==bytes.fromhex('08740090'+'08a11191'+'080000f9'+'fd7bc1a8'+'c0035fd6'),'Its protected constructor stores that table')
audio_bindings|={'_native_ioa2_super_'+n:audio_bindings[next(k for k in audio_bindings if k.startswith(p))] for n,p in {
    'free':'__ZN14IOAudio2Device4freeEv','start':'__ZN14IOAudio2Device5startEP','startIOEngine':'__ZN14IOAudio2Device13startIOEngineEv',
    'stopIOEngine':'__ZN14IOAudio2Device12stopIOEngineEv','startIOEngineWithFlags':'__ZN14IOAudio2Device22start',
    'stopIOEngineWithFlags':'__ZN14IOAudio2Device21stopIOE','getIOEngineStatus':'__ZNK14IOAudio2Device17getIOEngineStatusEv'}.items()}
audio_asm=OUT/'audio-bindings.S'
audio_asm.write_text(''.join(f'.globl {n}\n.set {n}, {a:#x}\n' for n,a in sorted(audio_bindings.items())))
run(['xcrun','clang','-target',TRIPLE,'-isysroot',sdk,'-c',audio_asm,'-o',OUT/'audio-bindings.o'])
run(['xcrun','clang','-target',TRIPLE,'-isysroot',sdk,'-std=c11','-Oz','-mkernel','-fapple-kext','-ffreestanding','-mgeneral-regs-only',
     '-Wall','-Wextra','-Werror','-I',audio/'include','-c',audio/'src/NativeIOA2Core.c','-o',OUT/'NativeIOA2Core.o'])
audio_source=audio/'src/NativeIOA2Audio.cpp';audio_obj=OUT/'NativeIOA2Audio.o';audio_late=OUT/'NativeIOA2Audio.late.o'
sound_source=ROOT/'kits/qemu/Sound.cpp';sound_obj=OUT/'Sound.o'
for origin,made in ((audio_source,audio_obj),(sound_source,sound_obj)):
    run([str(origin) if str(arg)==str(source) else str(made) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd]
        +['-I',str(audio/'include')],cwd=r['directory'])
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_NativeIOA2Audio.cpp',audio_obj,audio_late])
require(code(audio_obj.read_bytes(),macho(audio_obj.read_bytes()))==code(audio_late.read_bytes(),macho(audio_late.read_bytes())),
        'Audio instructions unchanged by late init staging')
# The display backend, its probe, the key store and the HID input: sheng's boot process, log, reset, touch panel, CPU
# frequency and GPU power objects stay out (they drive sheng hardware or need its kit and NativeAdreno).
archive=OUT/'libNativeLegacyDisplay.late.a';archive.unlink(missing_ok=True)
kernel=ROOT.parent/'kernel/kernel.macho'
reference=ROOT/'build/xnu-prelink/native-owner-ufs-cpu-desktop-qemu-candidate.macho'
reference.parent.mkdir(parents=True,exist_ok=True)
reference.write_bytes(kernel.read_bytes());reference.with_suffix('.json').write_bytes(kernel.with_suffix('.json').read_bytes())
print(run(['python3',ROOT/'scripts/build-sheng-hid-input.py'],text=True),end='')
hid_dir=ROOT/'build/sheng-hid-input'
# The pencil and the keyboard (HidDevices.cpp): one more subclass of the original IOHIDDevice, with the methods NativeHidInput overrides, so
# that builder's bindings are all it needs; HidDevices.cpp runs its class's initializer after NativeHidInput's.
hid_devices_source=ROOT/'kits/qemu/HidDevices.cpp'
hid_devices_obj=OUT/'HidDevices.o';hid_devices_late=OUT/'HidDevices.late.o'
run([str(hid_devices_source) if str(arg)==str(source) else str(hid_devices_obj) if str(arg)==str(OUT/'LegacyDisplayProbe.o') else arg for arg in cmd]
    +['-I',str(hid_dir)],cwd=r['directory'])
bound={line.split()[1] for line in (hid_dir/'original-bindings.S').read_text().splitlines() if line.startswith('.globl')}
hid_imports={name for name in undefined_symbols(hid_devices_obj.read_bytes()) if '11IOHIDDevice' in name}
require(hid_imports<=bound,'Only the qualified original IOHIDDevice imports: '+' '.join(sorted(hid_imports-bound)))
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_HidDevices.cpp',hid_devices_obj,hid_devices_late])
require(code(hid_devices_obj.read_bytes(),macho(hid_devices_obj.read_bytes()))==code(hid_devices_late.read_bytes(),macho(hid_devices_late.read_bytes())),
        'Owned HID device instructions unchanged by late init staging')
print(run(['python3',ROOT/'scripts/build-arm-driver.py','NativeKeyStoreEvents'],text=True),end='')
keyevents=ROOT/'build/apple-key-store-state'
keyevents_late=keyevents/'NativeKeyStoreEvents.late.o'
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func',
     '--globalize-symbol=__GLOBAL__sub_I_NativeKeyStoreEvents.cpp',
     keyevents/'NativeKeyStoreEvents.o',keyevents_late])
require(code((keyevents/'NativeKeyStoreEvents.o').read_bytes(),macho((keyevents/'NativeKeyStoreEvents.o').read_bytes()))==
        code(keyevents_late.read_bytes(),macho(keyevents_late.read_bytes())),'Owned event-service instructions unchanged by late init staging')
run(['xcrun','ar','rcs',archive,late,OUT/'original-bindings.o',OUT/'LegacyDisplayProbe.o',keystore_obj,keyevents_late,
     hid_obj,touch_obj,virtio_input_obj,virtio_net_late,data_store_obj,battery_late,shared_window_obj,clock_obj,metal_publish_obj,accelerator_late,OUT/'accelerator-bindings.o',
     hid_devices_late,hid_dir/'NativeHidInput.late.o',hid_dir/'hid-original-bindings.o',
     audio_late,sound_obj,OUT/'NativeIOA2Core.o',OUT/'audio-bindings.o'])
sources=[ROOT/'drivers/GopFramebuffer/NativeLegacyDisplay.cpp',ROOT/'drivers/GopFramebuffer/NativeLegacyRequest.h',source,
         keystore_source,ROOT/'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',hid_source,touch_source,virtio_input_source,virtio_net_source,data_store_source,battery_source,sound_source,audio_source,hid_devices_source,
         shared_window_source,metal_publish_source,accelerator_source,ROOT/'drivers/QemuMetalFrontend/OriginalAcceleratorABI.h',
         ROOT/'drivers/ShengHidInput/NativeHidInput.cpp',ROOT/'scripts/build-sheng-hid-input.py']
print(run(['python3',ROOT/'scripts/build-arm-driver.py','NativeGOPPresenter'],text=True),end='')
gop=ROOT/'build/native-gop-presenter';gop_late=gop/'NativeGOPPresenter.late.o'
run([llvm/'llvm-objcopy','--remove-section=__DATA,__mod_init_func','--globalize-symbol=__GLOBAL__sub_I_NativeGOPPresenter.cpp',
     gop/'NativeGOPPresenter.o',gop_late])
require(code((gop/'NativeGOPPresenter.o').read_bytes(),macho((gop/'NativeGOPPresenter.o').read_bytes()))==
        code(gop_late.read_bytes(),macho(gop_late.read_bytes())),'Owned presenter instructions unchanged by late init staging')
run(['xcrun','ar','rcs',archive,gop_late])
sources.extend([ROOT/'drivers/GopFramebuffer/NativeGOPPresenter.cpp',ROOT/'drivers/GopFramebuffer/NativeGOPWire.h'])
(OUT/'build-report.json').write_text(json.dumps(dict(
    source_sha256={str(p.relative_to(ROOT)):sha(p) for p in sources},generated_abi_sha256=sha(OUT/'OriginalLegacyFramebufferABI.h'),
    original_candidate_sha256=sha(candidate),original_audit_sha256=sha(ROOT/'build/display-analysis/mobile-graphics-legacy-abi.json'),
    compiled_object_sha256=sha(obj),late_object_sha256=sha(late),archive_sha256=sha(archive),
    bindings={n:hex(v) for n,v in bindings.items()},virtual_entries=358,owned_entries=owned,inherited_native_entries=native,
    guarded_backend_leaves=[i for i in pure if i not in (213,337)],original_instructions_modified=False,driver_initialized=False,display_presented=False,desktop=False),indent=2)+'\n')
print('Built genuine original Legacy inheritance/dispatch; seven backend leaves still guarded, runtime lifecycle unqualified')
