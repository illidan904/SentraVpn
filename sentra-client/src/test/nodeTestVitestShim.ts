import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  it as vitestIt,
  test as vitestTest,
} from 'vitest';

type NodeTestContext = {
  test: (
    name: string,
    optsOrFn: Record<string, unknown> | NodeTestFn,
    maybeFn?: NodeTestFn
  ) => Promise<void>;
};

type NodeTestFn = (t: NodeTestContext) => void | Promise<void>;

function createSubtestContext(): NodeTestContext {
  return {
    async test(
      _subName: string,
      optsOrFn: Record<string, unknown> | NodeTestFn,
      maybeFn?: NodeTestFn
    ): Promise<void> {
      const fn = typeof optsOrFn === 'function' ? optsOrFn : maybeFn;
      if (fn) {
        await fn(createSubtestContext());
      }
    },
  };
}

function adaptNodeTestArgs(
  name: string,
  optsOrFn: Record<string, unknown> | NodeTestFn,
  maybeFn?: NodeTestFn
): [string, () => Promise<void>] {
  const fn = typeof optsOrFn === 'function' ? optsOrFn : maybeFn;
  return [
    name,
    async () => {
      if (fn) {
        await fn(createSubtestContext());
      }
    },
  ];
}

function nodeTest(
  name: string,
  optsOrFn: Record<string, unknown> | NodeTestFn,
  maybeFn?: NodeTestFn
): void {
  const [testName, runner] = adaptNodeTestArgs(name, optsOrFn, maybeFn);
  vitestTest(testName, runner);
}

nodeTest.skip = function skipTest(
  name: string,
  optsOrFn: Record<string, unknown> | NodeTestFn,
  maybeFn?: NodeTestFn
): void {
  const [testName, runner] = adaptNodeTestArgs(name, optsOrFn, maybeFn);
  vitestTest.skip(testName, runner);
};

nodeTest.only = function onlyTest(
  name: string,
  optsOrFn: Record<string, unknown> | NodeTestFn,
  maybeFn?: NodeTestFn
): void {
  const [testName, runner] = adaptNodeTestArgs(name, optsOrFn, maybeFn);
  vitestTest.only(testName, runner);
};

function it(
  name: string,
  optsOrFn: Record<string, unknown> | NodeTestFn,
  maybeFn?: NodeTestFn
): void {
  const [testName, runner] = adaptNodeTestArgs(name, optsOrFn, maybeFn);
  vitestIt(testName, runner);
}

export {
  afterAll as after,
  afterEach,
  beforeAll as before,
  beforeEach,
  describe,
  it,
  nodeTest as test,
};

export default nodeTest;
