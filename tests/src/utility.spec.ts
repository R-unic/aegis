import { Assert, Fact } from "@rbxts/runit";
import { concatenateBuffers } from "@rbxts/aegis/utility";

class UtilityTest {
  @Fact
  public concatenateBuffers(): void {
    const a = buffer.create(6);
    buffer.writeu32(a, 0, 420);
    buffer.writeu16(a, 4, 69);

    const b = buffer.create(1);
    buffer.writei8(b, 0, -69);

    const c = buffer.create(4);
    buffer.writeu16(c, 0, 13);
    buffer.writeu16(c, 2, 37);

    const concatenated = concatenateBuffers(a, b, c);
    Assert.equal(420, buffer.readu32(concatenated, 0));
    Assert.equal(69, buffer.readu16(concatenated, 4));
    Assert.equal(-69, buffer.readi8(concatenated, 6));
    Assert.equal(13, buffer.readu16(concatenated, 7));
    Assert.equal(37, buffer.readu16(concatenated, 9));
  }
}

export = UtilityTest;