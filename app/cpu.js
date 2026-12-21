// Teaching simulator for the exact instructions emitted by src/match.asm.
// Only matchCode supplies instructions. File bytes enter through MOV CL.
// The two input buffers each use their own base of zero. No host calls.
function findPattern(data, signature) {
  const code = matchCode, stack = [];
  let eax = 0, ebx = 0, ecx = data.length, edx = signature.length;
  let esi = 0, edi = 0, pc = 0, zero = false, carry = false;
  let budget = (ecx+1) * (24 + 6*edx);

  function expect(value) {
    if (code[pc++] !== value) throw Error('Unsupported instruction operand');
  }
  function jump(taken) {
    const delta = code[pc++];
    if (taken) pc += delta < 128 ? delta : delta - 256;
  }
  while (--budget >= 0) {
    switch (code[pc++]) {
      case 0x53: stack.push(ebx); break;
      case 0x56: stack.push(esi); break;
      case 0x51: stack.push(ecx); break;
      case 0x59: ecx = stack.pop(); break;
      case 0x5e: esi = stack.pop(); break;
      case 0x5b: ebx = stack.pop(); break;
      case 0x85: expect(0xd2); zero = edx === 0; break;  // TEST EDX, EDX
      case 0x2b: expect(0xca); carry = ecx < edx; ecx -= edx; break;
      case 0x33:                                         // XOR a register with itself
        if (code[pc] === 0xc0) {pc++; eax = 0}
        else {expect(0xdb); ebx = 0}
        break;
      case 0x8a:                                         // MOV CL, [ESI+EBX]
        expect(0x0c); expect(0x1e);
        if (esi + ebx >= data.length) throw Error('File bound exceeded');
        ecx = (ecx & ~255) | data[esi + ebx];
        break;
      case 0x3a:                                         // CMP CL, [EDI+EBX]
        expect(0x0c); expect(0x1f);
        if (edi + ebx >= signature.length) throw Error('Rule bound exceeded');
        zero = (ecx & 255) === signature[edi + ebx];
        break;
      case 0x40: eax++; break;
      case 0x43: ebx++; break;
      case 0x46: esi++; break;
      case 0x3b:
        if (code[pc] === 0xda) {pc++; carry = ebx < edx; zero = ebx === edx}
        else {expect(0xc1); carry = eax < ecx; zero = eax === ecx}
        break;
      case 0x74: jump(zero); break;
      case 0x75: jump(!zero); break;
      case 0x72: jump(carry); break;
      case 0x76: jump(carry || zero); break;
      case 0xeb: jump(true); break;
      case 0xb8: eax = new DataView(code.buffer).getInt32(pc,true); pc += 4; break;
      case 0xc3:
        if (stack.length) throw Error('Unbalanced stack');
        return eax;
      default: throw Error('Unsupported instruction');
    }
  }
  throw Error('Instruction limit reached');
}
