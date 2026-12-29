"""Offline SPIR-V form of the shaders that `usse.py` lowers (D49).

The input is the lowered program itself: the C++ statements over 32-bit registers that `usse.primary_program`
returns, whose vocabulary is small and closed. They are evaluated symbolically into one expression graph per
program, so the Vulkan backend runs the same operations as the software renderer. Arithmetic the software evaluates
in double rounds to F32 here, and values whose handling is unaudited follow IEEE instead of stopping: a GPU
invocation cannot stop the session. A statement or interface outside the vocabulary raises Unsupported; the program
then has no SPIR-V and its draws stay on the software renderer.

`program` returns the bytes the runtime expands (src/gxm_vulkan.cpp, `unpack_program`): LEB128 numbers holding the
stage, its interface and the SPIR-V words with opcode and length apart.
"""
import re
import struct
from functools import lru_cache


class Unsupported(ValueError):
    pass


# Descriptor bindings of set 0, shared with src/gxm_vulkan.cpp.
VERTEX_UNIFORMS, FRAGMENT_UNIFORMS, VERTEX_BUFFER, FRAGMENT_TEXTURES, VERTEX_TEXTURES = 0, 1, 2, 3, 19
MAGIC, VERSION = 0x07230203, 0x00010300

TOKEN = re.compile(r'\s*(?:(0x[0-9a-f]+)u?|(\d+\.\d+)f?|(\d+)u?|((?:std::|psvn::)?[A-Za-z_]\w*)|(<<|>>|<=|>=|==|!=|&&|[-+*/&|^~!<>?:(),\[\]]))')
LEVELS = {'?': 1, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8,
          '+': 9, '-': 9, '*': 10, '/': 10}


@lru_cache(maxsize=None)
def parse(text):
    """The syntax tree of one C++ expression of the lowering."""
    tokens, at = [], 0
    while at < len(text):
        match = TOKEN.match(text, at)
        if not match:
            raise Unsupported(f'unknown syntax in {text!r}')
        tokens.append(match.groups())
        at = match.end()
    position = 0

    def peek():
        return tokens[position][4] if position < len(tokens) else None

    def take(symbol=None):
        nonlocal position
        if position >= len(tokens) or symbol and tokens[position][4] != symbol:
            raise Unsupported(f'expected {symbol} in {text!r}')
        position += 1
        return tokens[position - 1]

    def arguments(close):
        items = []
        while peek() != close:
            items.append(expression(1))
            if peek() == ',':
                take()
        take(close)
        return tuple(items)

    def primary():
        hexadecimal, real, number, name, symbol = take()
        if hexadecimal:
            return 'const', int(hexadecimal, 16)
        if real:
            return 'real', float(real)
        if number:
            return 'const', int(number)
        if symbol == '(':
            inner = expression(1)
            take(')')
            return inner
        if symbol in ('-', '~', '!'):
            return 'unary', symbol, primary()
        if not name:
            raise Unsupported(f'unknown syntax in {text!r}')
        if peek() == '[':
            take()
            index = take()
            take(']')
            return 'register', name, int(index[2])
        if peek() == '<' and name in ('std::bit_cast', 'psvn::usse_sop2'):
            take()
            template = []
            while peek() != '>':
                entry = take()
                if entry[4] != ',':
                    template.append(entry[3] or int(entry[2]))
            take('>')
            take('(')
            return 'call', name, tuple(template), arguments(')')
        if peek() == '(':
            take()
            return 'call', name, (), arguments(')')
        return 'name', name

    def expression(level):
        left = primary()
        while LEVELS.get(peek(), 0) >= level:
            symbol = take()[4]
            if symbol == '?':
                yes = expression(1)
                take(':')
                left = 'choose', left, yes, expression(1)
            else:
                left = 'binary', symbol, left, expression(LEVELS[symbol] + 1)
        return left

    result = expression(1)
    if position != len(tokens):
        raise Unsupported(f'unknown syntax in {text!r}')
    return result


def float_bits(value):
    return struct.unpack('<I', struct.pack('<f', value))[0]


EXTENDED = {'roundeven': 2, 'abs': 4, 'floor': 8, 'exp2': 29, 'log2': 30, 'rsq': 32, 'min': 37, 'max': 40, 'clamp': 43, 'fma': 50}
FLOAT_OPS = {'neg': 127, 'fadd': 129, 'fsub': 131, 'fmul': 133, 'fdiv': 136}
WORD_OPS = {'add': 128, 'mul': 132, 'shr': 194, 'shl': 196, 'or': 197, 'xor': 198, 'and': 199, 'not': 200}
COMPARE_OPS = {'==': 180, '!=': 183, '<': 184, '>': 186, '<=': 188, '>=': 190}
WORD_FOLDS = {'add': lambda a, b: a + b, 'mul': lambda a, b: a * b, 'shr': lambda a, b: a >> b, 'shl': lambda a, b: a << b,
              'or': lambda a, b: a | b, 'xor': lambda a, b: a ^ b, 'and': lambda a, b: a & b}


class Graph:
    """Hash-consed expressions. A value is an index into `nodes`; its operation fixes its type: words, floats or booleans."""

    def __init__(self):
        self.nodes, self.index = [], {}

    def make(self, *key):
        found = self.index.get(key)
        if found is None:
            found = self.index[key] = len(self.nodes)
            self.nodes.append(key)
        return found

    def word(self, value):
        return self.make('word', value & 0xffffffff)

    def real(self, value):
        return self.make('real', float_bits(value))

    def constant(self, node):
        return self.nodes[node][1] if self.nodes[node][0] == 'word' else None

    def half_source(self, node):
        """The register and lane when a word is one half of another one."""
        operation, *args = self.nodes[node]
        if operation == 'and' and self.constant(args[1]) == 0xffff:
            inner = self.half_source(args[0])
            return inner if inner else (args[0], 0)
        if operation == 'shr' and self.constant(args[1]) == 16:
            return args[0], 1
        return None

    def binary(self, name, a, b):
        x, y = self.constant(a), self.constant(b)
        if x is not None and y is not None:
            return self.word(WORD_FOLDS[name](x, y))
        if y == 0 and name in ('or', 'xor', 'add', 'shl', 'shr'):
            return a
        if x == 0 and name in ('or', 'xor', 'add'):
            return b
        if name == 'and':
            if y == 0:
                return b
            if y == 0xffff and (self.nodes[a][0] == 'half' or self.half_source(a)):
                return a
        if name == 'or' and self.nodes[a][0] == 'half' and self.nodes[b][0] == 'shl' and self.constant(self.nodes[b][2]) == 16 \
                and self.nodes[self.nodes[b][1]][0] == 'half':
            return self.make('pack', self.nodes[a][1], self.nodes[self.nodes[b][1]][1])
        return self.make(name, a, b)

    def bits(self, node):
        """The word of a float."""
        operation, *args = self.nodes[node]
        return self.word(args[0]) if operation == 'real' else args[0] if operation == 'float' else self.make('bits', node)

    def float(self, node):
        """The float of a word."""
        operation, *args = self.nodes[node]
        if operation == 'word':
            return self.make('real', args[0])
        if operation == 'bits':
            return args[0]
        if operation == 'xor' and self.constant(args[1]) == 0x80000000:
            return self.make('neg', self.float(args[0]))
        if operation == 'and' and self.constant(args[1]) == 0x7fffffff:
            return self.make('abs', self.float(args[0]))
        return self.make('float', node)

    def from_half(self, node):
        operation, *args = self.nodes[node]
        if operation == 'word':
            half = args[0] & 0xffff
            return self.real(struct.unpack('<e', struct.pack('<H', half))[0])
        if operation == 'xor' and self.constant(args[1]) == 0x8000:
            return self.make('neg', self.from_half(args[0]))
        if operation == 'and' and self.constant(args[1]) == 0x7fff:
            return self.make('abs', self.from_half(args[0]))
        source = self.half_source(node) or (node, 0)
        return self.make('unpack', *source)


class Evaluator:
    """Runs lowered statements over a register state of graph values."""

    def __init__(self, graph, registers):
        self.graph, self.registers, self.locals = graph, registers, {}
        self.rgba = None
        self.killed = None

    def register(self, name, index):
        return self.registers(name, index)

    def evaluate(self, tree):
        """(type, value): 'u' for words, 'f' for floats, 'b' for booleans."""
        g, kind = self.graph, tree[0]
        if kind == 'const':
            return 'u', g.word(tree[1])
        if kind == 'real':
            return 'f', g.real(tree[1])
        if kind == 'name':
            if tree[1] not in self.locals:
                raise Unsupported(f'unknown name {tree[1]}')
            return 'u', self.locals[tree[1]]
        if kind == 'register':
            return ('b' if tree[1] == 'p' else 'u'), self.register(tree[1], tree[2])
        if kind == 'unary':
            of, value = self.evaluate(tree[2])
            if tree[1] == '~' and of == 'u':
                return 'u', g.word(~g.constant(value)) if g.constant(value) is not None else g.make('not', value)
            if tree[1] == '!' and of == 'b':
                return 'b', g.make('lnot', value)
            if tree[1] == '-' and of == 'f':
                return 'f', g.make('neg', value)
            raise Unsupported(f'unary {tree[1]} of {of}')
        if kind == 'choose':
            condition, yes, no = map(self.evaluate, tree[1:])
            if condition[0] != 'b' or yes[0] != no[0]:
                raise Unsupported('mixed types in a selection')
            return yes[0], g.make('select' + yes[0], condition[1], yes[1], no[1])
        if kind == 'binary':
            (left, a), (right, b) = self.evaluate(tree[2]), self.evaluate(tree[3])
            symbol = tree[1]
            if left != right:
                raise Unsupported(f'mixed types in {symbol}')
            if left == 'f':
                if symbol in COMPARE_OPS:
                    return 'b', g.make('compare', symbol, a, b)
                return 'f', g.make({'+': 'fadd', '-': 'fsub', '*': 'fmul', '/': 'fdiv'}[symbol], a, b)
            name = {'+': 'add', '*': 'mul', '&': 'and', '|': 'or', '^': 'xor', '<<': 'shl', '>>': 'shr'}.get(symbol)
            if left != 'u' or not name:
                raise Unsupported(f'operator {symbol} on {left}')
            return 'u', g.binary(name, a, b)
        return self.call(*tree[1:])

    def floats(self, arguments):
        """Word arguments of a USSE operation as floats."""
        return [self.graph.float(self.word(tree)) for tree in arguments]

    def word(self, tree):
        kind, value = self.evaluate(tree)
        if kind != 'u':
            raise Unsupported(f'a word is expected, not {kind}')
        return value

    def number(self, tree):
        kind, value = self.evaluate(tree)
        if kind != 'f':
            raise Unsupported(f'a number is expected, not {kind}')
        return value

    def call(self, name, template, arguments):
        g = self.graph
        if name == 'std::bit_cast':
            kind, value = self.evaluate(arguments[0])
            if (template, kind) == (('float',), 'u'):
                return 'f', g.float(value)
            if (template, kind) == (('uint32_t',), 'f'):
                return 'u', g.bits(value)
            raise Unsupported('unknown bit cast')
        if name in ('double', 'float'):
            kind, value = self.evaluate(arguments[0])
            return 'f', value if kind == 'f' else g.make('tofloat', value)
        if name in ('uint32_t', 'int32_t'):
            return 'u', self.word(arguments[0])
        if name == 'uint16_t':
            return 'u', g.binary('and', self.word(arguments[0]), g.word(0xffff))
        if name == 'int16_t':
            return 'u', g.make('signed16', self.word(arguments[0]))
        if name in ('std::min', 'std::max'):
            return 'f', g.make(name[5:], *map(self.number, arguments))
        if name == 'std::floor':
            return 'f', g.make('floor', self.number(arguments[0]))
        if not name.startswith('psvn::usse_'):
            raise Unsupported(f'unknown function {name}')
        name = name[11:]
        if name in ('move_f32', 'mul_one'):
            return 'u', self.word(arguments[0])
        if name == 'f32':
            return 'f', self.floats(arguments)[0]
        if name == 'f16':
            return 'f', g.from_half(self.word(arguments[0]))
        if name == 'unpack_f16':
            return 'u', g.bits(g.from_half(self.word(arguments[0])))
        if name == 'pack_f16':
            return 'u', g.make('half', self.floats(arguments)[0])
        if name == 'round_f16':
            return 'u', g.make('half', self.number(arguments[0]))
        if name == 'round_f32':
            return 'u', g.bits(self.number(arguments[0]))
        if name == 'fma':
            a, b, c = map(self.number, arguments)
            return 'f', g.make('fadd', g.make('fmul', a, b), c)
        if name == 'fmad_f32':
            return 'u', g.bits(g.make('fma', *self.floats(arguments)))
        if name == 'mul_f32':
            return 'u', g.bits(g.make('fmul', *self.floats(arguments)))
        if name == 'dot_f32':
            terms = self.floats(arguments[1:1 + 2 * arguments[0][1]])
            total = g.make('fmul', terms[0], terms[1])
            for k in range(2, len(terms), 2):
                total = g.make('fma', terms[k], terms[k + 1], total)
            return 'u', g.bits(total)
        if name == 'rcp_f32':
            return 'u', g.bits(g.make('fdiv', g.real(1.0), self.floats(arguments)[0]))
        # The square root of zero is RCP(RSQ(0)) and pow(0, y) is EXP(y * LOG(0)), so both infinities are exact.
        if name in ('rsq_f32', 'log_f32'):
            x = self.floats(arguments)[0]
            zero = g.make('compare', '==', x, g.real(0.0))
            infinity = 0x7f800000 if name == 'rsq_f32' else 0xff800000
            return 'u', g.bits(g.make('selectf', zero, g.make('real', infinity), g.make('rsq' if name == 'rsq_f32' else 'log2', x)))
        if name == 'exp_f32':
            return 'u', g.bits(g.make('exp2', self.floats(arguments)[0]))
        if name == 'unorm8':
            return 'u', self.unorm8(self.number(arguments[0]))
        if name == 'unorm16':
            return 'u', self.unorm8(self.number(arguments[0]), 65535.0)
        if name == 'indexed':
            array, scale, first, count = arguments[0][1], *(argument[1] for argument in arguments[2:])
            index = g.binary('add', g.binary('mul', g.binary('and', self.word(arguments[1]), g.word(0xffff)), g.word(scale)), g.word(first))
            value = g.make('uniform', index)
            for word in range(count if array == 'sx' else 0):  # those that the update program replaced
                now = self.register('sx', word)
                if now != self.register('sa', word):
                    value = g.make('selectu', g.make('equal', index, g.word(word)), now, value)
            return 'u', value
        if name == 'offset':
            return 'u', g.binary('and', self.word(arguments[0]), g.word(0xffff))
        if name in ('pack_s16', 'pack_u16'):
            return 'u', g.binary('and', g.make('toint', self.floats(arguments)[0]), g.word(0xffff))
        if name == 'uniform_buffer':
            return 'u', g.word(g.buffers[arguments[0][1]])  # addresses count from the first byte of all buffers
        if name == 'sop2':
            return 'u', self.sop2(template, *map(self.word, arguments))
        raise Unsupported(f'unknown operation {name}')

    def unorm8(self, value, scale=255.0):
        g = self.graph
        clamped = g.make('clamp', value, g.real(0.0), g.real(1.0))
        return g.make('toword', g.make('roundeven', g.make('fmul', clamped, g.real(scale))))

    def sop2(self, template, first, second):
        """psvn::usse_sop2 of include/psvn/usse.hpp."""
        g = self.graph
        color1, color2, alpha1, alpha2, complement = template
        one = g.real(1.0)

        def lanes(value):
            return [g.make('fdiv', g.make('tofloat', g.binary('and', g.binary('shr', value, g.word(8 * k)), g.word(255))), g.real(255.0))
                    for k in range(4)]

        a, b = lanes(first), lanes(second)
        if complement & 1:
            a = [g.make('fsub', one, value) for value in a]
        result = g.word(0)
        for k in range(4):
            def factor(selector, bit):
                value = (g.real(0.0), a[k], b[k], a[3], b[3])[selector]
                return g.make('fsub', one, value) if complement & bit else value
            x, y = (factor(color1, 2), factor(color2, 4)) if k < 3 else (factor(alpha1, 8), factor(alpha2, 16))
            lane = self.unorm8(g.make('fadd', g.make('fmul', a[k], x), g.make('fmul', b[k], y)))
            result = g.binary('or', result, g.binary('shl', lane, g.word(8 * k)))
        return result

    SAMPLE = re.compile(r'const auto rgba=psvn::usse_(sample_2d|sample_cube|gather_2d)(_f32)?(_replaced)?\((.*)\);')
    LOAD = re.compile(r'psvn::usse_load\((.*),&(\w+)\[(\d+)\],(\d+)\);')
    LOAD_UNIFORM = re.compile(r'psvn::usse_load_uniform\(sa,(.*),&(\w+)\[(\d+)\],(\d+)\);')
    PREDICATED = re.compile(r'if\((!?)p\[(\d)\]\)p\[(\d)\]=(.*);')
    ASSIGN = re.compile(r'(\w+)\[(\d+)\]=(.*);')

    def sample(self, match):
        g = self.graph
        form, f32, replaced, arguments = match.groups()
        call = parse(f'call({arguments})')
        unit = call[3][0][1]
        coordinates = self.floats(call[3][1:])
        if form == 'gather_2d':
            texel = g.make('gather', unit, *coordinates)
            values = [g.make('lane', texel, k) for k in range(4)]
            weights = [g.make('weight', unit, *coordinates, k) for k in range(4)]
            return self.stored(values, f32) + self.stored(weights, None)
        if form == 'sample_cube':
            texel = g.make('cube', unit, *coordinates)
        else:
            texel = g.make('level' if replaced else 'sample', unit, *coordinates)
        return self.stored([g.make('lane', texel, k) for k in range(4)], f32)

    def stored(self, values, f32):
        g = self.graph
        return [g.bits(value) for value in values] if f32 else [g.make('pack', values[0], values[1]), g.make('pack', values[2], values[3])]

    def statement(self, line):
        """Runs one statement; `line` has no surrounding space."""
        if line in ('{', '}', '(void)sa;', 'if(psvn::usse_neighbour_done)return;') or line.endswith(']{};'):
            return
        if line.startswith('for('):
            match = re.fullmatch(r'for\(unsigned i=0;i<(\d+);i\+\+\)sx\[i\]=sa\[i\];', line)
            if not match:
                raise Unsupported(f'unknown loop {line!r}')
            for index in range(int(match[1])):
                self.assign('sx', index, self.register('sa', index))
            return
        if line == 'if(!p[1]&&psvn::usse_kill())return;':
            test = self.graph.make('lnot', self.register('p', 1))
            self.killed = test if self.killed is None else self.graph.make('lor', self.killed, test)
            return
        if line.startswith('const uint32_t v'):
            name, _, text = line[15:-1].partition('=')
            self.locals[name] = self.word(parse(text))
            return
        match = self.SAMPLE.fullmatch(line)
        if match:
            self.rgba = self.sample(match)
            return
        match, operation = self.LOAD.fullmatch(line), 'fetch'
        if not match:
            match, operation = self.LOAD_UNIFORM.fullmatch(line), 'uniform'
        if match:
            address = self.word(parse(match[1]))
            for k in range(int(match[4])):
                self.assign(match[2], int(match[3]) + k,
                            self.graph.make(operation, self.graph.binary('add', self.graph.binary('shr', address, self.graph.word(2)), self.graph.word(k))))
            return
        match = self.PREDICATED.fullmatch(line)
        if match:
            g, index = self.graph, int(match[3])
            test, old = self.register('p', int(match[2])), self.register('p', index)
            kind, value = self.evaluate(parse(match[4]))
            if kind != 'b':
                raise Unsupported(f'unexpected type in {line!r}')
            held = g.make('lnot', test) if not match[1] else test
            # (held or value) and (not held or old), without a conjunction among the operations
            self.assign('p', index, g.make('lnot', g.make('lor', g.make('lnot', g.make('lor', held, value)),
                                                          g.make('lnot', g.make('lor', g.make('lnot', held), old)))))
            return
        match = self.ASSIGN.fullmatch(line)
        if not match:
            raise Unsupported(f'unknown statement {line!r}')
        name, index, text = match[1], int(match[2]), match[3]
        if text.startswith('rgba['):
            self.assign(name, index, self.rgba[int(text[5:-1])])
        else:
            kind, value = self.evaluate(parse(text))
            if kind != ('b' if name == 'p' else 'u'):
                raise Unsupported(f'unexpected type in {line!r}')
            self.assign(name, index, value)


class State(Evaluator):
    """A register state: values written so far, then what `outside` gives for the others."""

    def __init__(self, graph, outside):
        super().__init__(graph, self.current)
        self.values, self.outside = {}, outside

    def current(self, name, index):
        key = name, index
        if key not in self.values:
            self.values[key] = self.outside(name, index)
        return self.values[key]

    def assign(self, name, index, value):
        self.values[name, index] = value


class Module:
    """SPIR-V assembly. Instructions are tuples (opcode, operand words...)."""

    def __init__(self, graph, fragment, uniforms=0):
        self.uniforms = uniforms
        self.graph, self.fragment = graph, fragment
        self.bound, self.known = 1, {}
        self.annotations, self.globals, self.code, self.interface = [], [], [], []
        self.capabilities = {1}
        self.memo, self.sources, self.attributes = {}, {}, []
        self.library = self.new()

    def new(self):
        self.bound += 1
        return self.bound - 1

    def declare(self, opcode, *operands, typed=False):
        """A type or constant, once per module. `typed` ones have their type before the result."""
        key = opcode, typed, *operands
        if key not in self.known:
            result = self.known[key] = self.new()
            self.globals.append((opcode, operands[0], result, *operands[1:]) if typed else (opcode, result, *operands))
        return self.known[key]

    def type(self, name):
        if name == 'void':
            return self.declare(19)
        if name == 'bool':
            return self.declare(20)
        if name == 'uint':
            return self.declare(21, 32, 0)
        if name == 'int':
            return self.declare(21, 32, 1)
        if name == 'float':
            return self.declare(22, 32)
        base, count = name[:-1], int(name[-1])
        return self.declare(23, self.type({'vec': 'float', 'uvec': 'uint', 'ivec': 'int'}[base]), count)

    def pointer(self, storage, type_):
        return self.declare(32, storage, type_)

    def word(self, value):
        return self.declare(43, self.type('uint'), value & 0xffffffff, typed=True)

    def real(self, bits):
        return self.declare(43, self.type('float'), bits, typed=True)

    def decorate(self, target, *words):
        self.annotations.append((71, target, *words))

    def variable(self, storage, type_, *decorations):
        result = self.new()
        self.globals.append((59, self.pointer(storage, type_), result, storage))
        for decoration in decorations:
            self.decorate(result, *decoration)
        if storage in (1, 3):
            self.interface.append(result)
        return result

    def emit(self, opcode, type_, *operands):
        result = self.new()
        self.code.append((opcode, type_, result, *operands))
        return result

    def extended(self, type_, number, *operands):
        return self.emit(12, type_, self.library, number, *operands)

    def block(self, binding, element, storage, count=None):
        """A buffer block with one array, read only."""
        key = 'block', binding
        if key not in self.sources:
            array = self.new()
            self.globals.append((28, array, element, self.word(count)) if count else (29, array, element))
            self.decorate(array, 6, 16 if count else 4)
            structure = self.new()
            self.globals.append((30, structure, array))
            self.decorate(structure, 2)
            self.annotations += [(72, structure, 0, 35, 0)] + ([] if count else [(72, structure, 0, 24)])
            self.sources[key] = self.variable(storage, structure, (34, 0), (33, binding))
        return self.sources[key]

    def texture(self, unit, cube):
        key = 'texture', unit
        found = self.sources.get(key)
        if found and found[1] != cube:
            raise Unsupported('one texture unit read as 2D and as a cube map')
        if not found:
            image = self.declare(25, self.type('float'), 3 if cube else 1, 0, 0, 0, 1, 0)
            sampled = self.declare(27, image)
            binding = (FRAGMENT_TEXTURES if self.fragment else VERTEX_TEXTURES) + unit
            found = self.sources[key] = self.variable(0, sampled, (34, 0), (33, binding)), cube, sampled, image
        return found

    def load_texture(self, unit, cube=False):
        variable, _, sampled, image = self.texture(unit, cube)
        return self.emit(61, sampled, variable), image

    def value(self, node):
        found = self.memo.get(node)
        if found is None:
            found = self.memo[node] = self.compute(*self.graph.nodes[node])
        return found

    def gather_base(self, unit, u, v):
        """The texel position of a gather, as in the software renderer: the coordinate minus half a texel, split into
        its whole part and the weights."""
        key = 'base', unit, u, v
        if key not in self.memo:
            loaded, image = self.load_texture(unit)
            self.capabilities.add(50)
            size = self.emit(103, self.type('ivec2'), self.emit(100, image, loaded), self.declare(43, self.type('int'), 0, typed=True))
            size = self.emit(111, self.type('vec2'), size)
            half = self.declare(44, self.type('vec2'), self.real(0x3f000000), self.real(0x3f000000), typed=True)
            at = self.emit(80, self.type('vec2'), self.value(u), self.value(v))
            texel = self.emit(131, self.type('vec2'), self.emit(133, self.type('vec2'), at, size), half)
            whole = self.extended(self.type('vec2'), 8, texel)
            one = self.declare(44, self.type('vec2'), self.real(0x3f800000), self.real(0x3f800000), typed=True)
            corner = self.emit(136, self.type('vec2'), self.emit(129, self.type('vec2'), whole, one), size)
            self.memo[key] = corner, self.emit(131, self.type('vec2'), texel, whole)
        return self.memo[key]

    def compute(self, operation, *args):
        uint, real, boolean = self.type('uint'), self.type('float'), self.type('bool')
        value = self.value
        if operation == 'word':
            return self.word(args[0])
        if operation == 'real':
            return self.real(args[0])
        if operation in WORD_OPS:
            return self.emit(WORD_OPS[operation], uint, *map(value, args))
        if operation in FLOAT_OPS:
            return self.emit(FLOAT_OPS[operation], real, *map(value, args))
        if operation in EXTENDED:
            return self.extended(real, EXTENDED[operation], *map(value, args))
        if operation == 'bits':
            return self.emit(124, uint, value(args[0]))
        if operation == 'float':
            return self.emit(124, real, value(args[0]))
        if operation == 'unpack':
            key = 'halves', args[0]
            if key not in self.memo:
                self.memo[key] = self.extended(self.type('vec2'), 62, value(args[0]))
            return self.emit(81, real, self.memo[key], args[1])
        if operation == 'pack':
            return self.extended(uint, 58, self.emit(80, self.type('vec2'), value(args[0]), value(args[1])))
        if operation == 'half':
            return self.extended(uint, 58, self.emit(80, self.type('vec2'), value(args[0]), self.real(0)))
        if operation == 'lane':
            return self.emit(81, real, value(args[0]), args[1])
        if operation == 'compare':
            return self.emit(COMPARE_OPS[args[0]], boolean, value(args[1]), value(args[2]))
        if operation in ('selectu', 'selectf'):
            return self.emit(169, uint if operation == 'selectu' else real, *map(value, args))
        if operation == 'equal':
            return self.emit(170, boolean, value(args[0]), value(args[1]))
        if operation == 'lnot':
            return self.emit(168, boolean, value(args[0]))
        if operation == 'lor':
            return self.emit(166, boolean, value(args[0]), value(args[1]))
        if operation == 'false':
            return self.declare(42, boolean, typed=True)
        if operation == 'tofloat':
            return self.emit(112, real, value(args[0]))
        if operation == 'toword':
            return self.emit(109, uint, value(args[0]))
        if operation == 'toint':
            return self.emit(124, uint, self.emit(110, self.type('int'), value(args[0])))
        if operation == 'signed16':
            shifted = self.emit(196, uint, value(args[0]), self.word(16))
            return self.emit(195, uint, shifted, self.word(16))
        if operation == 'sa':
            uniforms, count = FRAGMENT_UNIFORMS if self.fragment else VERTEX_UNIFORMS, (args[1] + 3) // 4
            block = self.block(uniforms, self.type('uvec4'), 2, count)
            pointer = self.emit(65, self.pointer(2, uint), block, self.word(0), self.word(args[0] // 4), self.word(args[0] % 4))
            return self.emit(61, uint, pointer)
        if operation == 'uniform':
            block = self.block(FRAGMENT_UNIFORMS if self.fragment else VERTEX_UNIFORMS, self.type('uvec4'), 2, (self.uniforms + 3) // 4)
            index = value(args[0])
            row, lane = self.emit(194, uint, index, self.word(2)), self.emit(199, uint, index, self.word(3))
            return self.emit(61, uint, self.emit(65, self.pointer(2, uint), block, self.word(0), row, lane))
        if operation == 'fetch':
            if self.fragment:
                raise Unsupported('buffer load in a fragment program')
            block = self.block(VERTEX_BUFFER, uint, 12)
            return self.emit(61, uint, self.emit(65, self.pointer(12, uint), block, self.word(0), value(args[0])))
        if operation == 'input':
            key = 'input', args[0]
            if key not in self.sources:  # a vertex attribute: the runtime binds the registers in this order
                self.sources[key] = self.variable(1, self.type('vec4'), (30, len(self.attributes)))
                self.attributes.append(args[0][1])
            if key not in self.memo:
                self.memo[key] = self.emit(61, self.type('vec4'), self.sources[key])
            return self.emit(81, real, self.memo[key], args[1])
        if operation == 'variable':
            return self.emit(61, boolean if args[0][0] == 'p' else uint, self.registers[args[0]])
        if operation in ('sample', 'level', 'cube'):
            unit, coordinates = args[0], args[1:]
            level = coordinates[2] if operation == 'level' else None
            loaded, _ = self.load_texture(unit, operation == 'cube')
            at = self.emit(80, self.type('vec3' if operation == 'cube' else 'vec2'), *map(value, coordinates[:2] if level is not None else coordinates))
            if level is None and self.fragment:
                return self.emit(87, self.type('vec4'), loaded, at)
            return self.emit(88, self.type('vec4'), loaded, at, 2, self.real(0) if level is None else value(level))
        if operation == 'gather':
            corner, _ = self.gather_base(args[0], args[1], args[2])
            return self.emit(96, self.type('vec4'), self.load_texture(args[0])[0], corner, self.word(0))
        if operation == 'weight':
            _, weights = self.gather_base(args[0], args[1], args[2])
            x, y = self.emit(81, real, weights, 0), self.emit(81, real, weights, 1)
            lane = args[3]
            if lane in (0, 3):
                x = self.emit(131, real, self.real(0x3f800000), x)
            if lane in (0, 1):
                y = self.emit(131, real, self.real(0x3f800000), y)
            return self.emit(133, real, x, y)
        raise Unsupported(f'unknown operation {operation}')

    def words(self, main):
        """The instruction list of the finished module."""
        head = [(17, capability) for capability in sorted(self.capabilities)]
        head += [(11, self.library, *literal('GLSL.std.450')), (14, 0, 1),
                 (15, 4 if self.fragment else 0, main, *literal('main'), *self.interface)]
        head += [(16, main, 7)] if self.fragment else []
        return head + self.annotations + self.globals + self.code


def literal(text):
    data = text.encode() + b'\0' * (4 - len(text) % 4)
    return struct.unpack(f'<{len(data) // 4}I', data)


def fragment_inputs(data, primary):
    """The program's iterated registers, decoded like rasterise_draw in src/gxm_render.cpp, which checks them again:
    iterators (slot, linear, components, half, register) and texture queries (slot, unit, lanes, half, cube, register)."""
    varyings = 44 + struct.unpack_from('<I', data, 44)[0]
    table = varyings + 16 + struct.unpack_from('<I', data, varyings + 16)[0]
    iterated, queries, register = [], [], 0
    for index in range(struct.unpack_from('<H', data, varyings + 12)[0]):
        attribute, unit, size, component = struct.unpack_from('<4I', data, table + 16 * index)
        if attribute & 0x4000f000 != 0xf000:
            name = attribute & 0x4000f000
            slot = {0xa000: 0, 0xb000: 1, 0xc000: 12}.get(name, 2 + (name >> 12))
            if slot > 12:
                raise Unsupported('position or sprite-coordinate inputs')
            half, components = attribute & 0x30100000 == 0x20000000, (attribute >> 22 & 3) + 1
            iterated.append((slot, not attribute & 0x02000000, components, half, register))
            register += (size >> 4 & 3) + 1
        if attribute & 0x40f != 0xf:
            half = component >> 4 & 3 == 2
            queries.append((2 + (attribute & 15), unit, 1 if component & 0x40 else 4, half, attribute & 0x310 == 0x300, register))
            register += (size >> 6 & 3) + 1
    if register > primary or any(slot > 11 for slot, *_ in queries):
        raise Unsupported('fragment inputs beyond the primary registers')
    return iterated, queries, data[varyings + 8]


def vertex_attributes(data):
    """The first PA register of every vertex attribute element."""
    start, found = 0x28 + struct.unpack_from('<I', data, 0x28)[0], []
    for index in range(struct.unpack_from('<I', data, 0x24)[0]):
        kind, _, elements, resource = struct.unpack_from('<HHII', data, start + 16 * index + 4)
        if kind & 15 == 0:
            found += [resource + 4 * element for element in range(max(elements, 1))]
    if len(set(found)) != len(found) or any(b - a < 4 for a, b in zip(sorted(found), sorted(found)[1:])):
        raise Unsupported('overlapping vertex attributes')
    return sorted(found)


def vertex_outputs(data, outputs):
    """The varying slots a vertex program writes: {slot: [(output register, half), ...]}, and its clip distance registers."""
    varyings = 44 + struct.unpack_from('<I', data, 44)[0]
    first, second, packed = struct.unpack_from('<3I', data, varyings + 16)
    slots, at = {}, 4
    for index in range(2):
        if first & 0x800 >> index:
            slots[index] = [(at + k, False) for k in range(4)]
            at += 4
    if first & 0x200:
        slots[12] = [(at, False)]
        at += 2
    for index in range(10):
        components = {0: 0, 1: 2, 3: 3, 7: 4}.get(second >> 3 * index & 7)
        if components is None:
            raise Unsupported('vertex TEXCOORD component selection')
        if components:
            slots[2 + index] = [(at + k, bool(packed >> index & 1)) for k in range(components)]
            at += components
    clip = list(range(at, at + bin(first & 0xff).count('1')))
    if at + len(clip) != outputs or not first & 0x1000 or first & 0xfff000 & ~0x1000 or len(clip) > 6:
        raise Unsupported('vertex output layout')
    return slots, clip


def split_blocks(lines):
    """Straight-line blocks of a program with forward branches: (statements, condition, target block), and None targets."""
    blocks, labels, body = [], {}, []
    for line in map(str.strip, lines):
        label, jump = re.fullmatch(r'L(\d+):;', line), re.fullmatch(r'(?:if\((!?)p\[(\d)\]\))?goto L(\d+);', line)
        if label:
            blocks.append([body, None, None])
            body = []
            labels[label[1]] = len(blocks)
        elif jump:
            condition = (int(jump[2]), jump[1] == '!') if jump[2] else ()
            blocks.append([body, condition, jump[3]])
            body = []
        else:
            body.append(line)
    blocks.append([body, None, None])
    return [(body, condition, None if target is None else labels[target]) for body, condition, target in blocks]


def buffer_offsets(data):
    """The uniform buffers a program reads from memory, as the draw joins them (gxm_render.cpp): the offset of each by its
    index, in ascending order and on 16 bytes, and the size of all. A category 4 parameter gives a buffer's size."""
    mode, count, start = (struct.unpack_from('<I', data, field)[0] for field in (0x18, 0x24, 0x28))
    sizes = {}
    for index in range(count):
        shape, size, buffer = struct.unpack_from('<III', data, 0x28 + start + 16 * index + 4)
        if shape & 15 == 4 and buffer < 14 and mode >> 2 * buffer & 3 == 2:
            sizes[buffer] = size
    offsets, total = {}, 0
    for buffer in sorted(sizes):
        offsets[buffer] = total
        total += sizes[buffer] + 15 & ~15
    return offsets, total


def program(data, registers, lines):
    primary, secondary, outputs, undefined = registers
    fragment = bool(struct.unpack_from('<I', data, 0x14)[0] & 1)
    if fragment and outputs:
        raise Unsupported('native color program')
    graph = Graph()
    graph.buffers = buffer_offsets(data)[0]
    module = Module(graph, fragment, secondary)
    void, vec4, real = module.type('void'), module.type('vec4'), module.type('float')
    initial, interface = {}, []
    if fragment:
        iterated, queries, color = fragment_inputs(data, primary)

        def varying(slot, linear):
            key = slot, linear
            if ('input', key) not in module.sources:
                variable = module.sources['input', key] = module.variable(1, vec4, (30, 2 * slot + linear), *([(13,)] if linear else []))
                interface.append((slot, linear, variable))
            return key

        for slot, linear, components, half, register in iterated:
            lanes = [graph.make('input', varying(slot, linear), k) for k in range(components)]
            if half:
                lanes += [graph.real(0.0)] * (components & 1)
                for k in range(0, len(lanes), 2):
                    initial['pa', register + k // 2] = graph.make('pack', lanes[k], lanes[k + 1])
            else:
                for k, lane in enumerate(lanes):
                    initial['pa', register + k] = graph.bits(lane)
        for slot, unit, count, half, cube, register in queries:
            at = [graph.make('input', varying(slot, False), k) for k in range(3 if cube else 2)]
            texel = graph.make('cube' if cube else 'sample', unit, *at)
            lanes = [graph.make('lane', texel, k) for k in range(count)]
            words = [graph.make('pack', lanes[0], lanes[1]), graph.make('pack', lanes[2], lanes[3])] if half else map(graph.bits, lanes)
            for k, word in enumerate(words):
                initial['pa', register + k] = word
    else:
        for base in vertex_attributes(data):
            for k in range(4):
                initial['pa', base + k] = graph.bits(graph.make('input', ('attribute', base), k))
        slots, clip = vertex_outputs(data, outputs)

    def outside(name, index):
        if name == 'sa':
            return graph.make('sa', index, secondary)
        if name == 'p':
            return graph.make('false')
        if name == 'pa' and not fragment and ('pa', index) not in initial:
            raise Unsupported('a vertex program reads an input register it does not declare')
        return initial.get((name, index), graph.word(0))

    text = [line.strip() for line in lines]
    blocks = split_blocks(text) if any('goto ' in line for line in text) else None
    main, start = module.new(), module.new()
    module.code += [(54, void, main, 0, module.declare(33, void)), (248, start)]
    if blocks:
        killed = run_blocks(module, blocks, outside)
        result = State(graph, lambda name, index: outside(name, index) if name == 'sa' else
                       graph.make('variable', (name, index)) if (name, index) in module.registers else outside(name, index))
    else:
        result = State(graph, outside)
        for line in text:
            result.statement(line)
        killed = result.killed

    if fragment:
        lanes = []
        for k in range(4):
            word = result.current('pa', color + k // 2)
            half = graph.binary('and', graph.binary('shr', word, graph.word(16)) if k & 1 else word, graph.word(0xffff))
            lanes.append(graph.from_half(half) if not undefined >> k & 1 else graph.real(0.0))
        values = [module.value(lane) for lane in lanes]
        raw = module.emit(80, vec4, *values)
        # An A8B8G8R8 surface stores the rounded byte before the blender reads it (usse_pack_u8n_f16).
        bytes_ = module.new()
        module.globals.append((48, module.type('bool'), bytes_))
        module.decorate(bytes_, 1, 0)
        full = module.declare(44, vec4, *[module.real(float_bits(255.0))] * 4, typed=True)
        ones, zeros = (module.declare(44, vec4, *[module.real(float_bits(x))] * 4, typed=True) for x in (1.0, 0.0))
        rounded = module.extended(vec4, 2, module.emit(133, vec4, module.extended(vec4, 43, raw, zeros, ones), full))
        condition = module.emit(80, module.declare(23, module.type('bool'), 4), *[bytes_] * 4)
        stored = module.emit(169, vec4, condition, module.emit(136, vec4, rounded, full), raw)
        if killed is not None:
            test, gone, kept = module.value(killed), module.new(), module.new()
            module.code += [(247, kept, 0), (250, test, gone, kept), (248, gone), (252,), (248, kept)]
        module.code.append((62, module.variable(3, vec4, (30, 0)), stored))
    else:
        position = [module.value(graph.float(result.current('out', k))) for k in range(4)]
        x, y, z, w = position
        block = module.declare(30, vec4, module.type('vec2'))
        module.decorate(block, 2)
        module.annotations += [(72, block, 0, 35, 0), (72, block, 1, 35, 16)]
        constants = module.variable(9, block)

        def constant(member, lane):
            pointer = module.emit(65, module.pointer(9, real), constants, module.word(member), module.word(lane))
            return module.emit(61, real, pointer)

        def place(value, scale, offset):
            return module.emit(129, real, module.emit(133, real, value, scale), module.emit(133, real, w, offset))

        window = module.emit(80, vec4, place(x, constant(0, 0), constant(0, 1)), place(y, constant(0, 2), constant(0, 3)),
                             place(z, constant(1, 0), constant(1, 1)), w)
        module.code.append((62, module.variable(3, vec4, (11, 0), (18,)), window))
        module.capabilities.add(32)
        distances = [module.emit(129, real, w, z), module.emit(131, real, w, z)]
        distances += [module.value(graph.float(result.current('out', register))) for register in clip]
        array = module.declare(28, real, module.word(len(distances)))
        module.code.append((62, module.variable(3, array, (11, 3)), module.emit(80, array, *distances)))
        for slot, sources in sorted(slots.items()):
            lanes = []
            for register, half in sources:
                word = result.current('out', register)
                value = graph.float(word)
                lanes.append(module.value(graph.from_half(graph.make('half', value)) if half else value))
            stored = module.emit(80, vec4, *lanes, *[module.real(0)] * (4 - len(lanes)))
            for linear in (0, 1):
                module.code.append((62, module.variable(3, vec4, (30, 2 * slot + linear)), stored))
    module.code += [(253,), (56,)]
    instructions = module.words(main)

    # The interface: what the runtime binds, and where it writes the locations that depend on the program pair.
    header = [int(fragment)]
    units = {unit: ('cube' if entry[1] else '2d') for (kind, unit), entry in
             ((key, entry) for key, entry in module.sources.items() if key[0] == 'texture')}
    gathers = {node[1] for node in graph.nodes if node[0] == 'gather'}
    sampled = {node[1] for node in graph.nodes if node[0] in ('sample', 'level')}
    # Units whose samples give more than their first component.
    whole = {graph.nodes[node[1]][1] for node in graph.nodes if node[0] == 'lane' and node[2] and graph.nodes[node[1]][0] in ('sample', 'cube', 'level')}
    masks = [sum(1 << unit for unit in chosen) for chosen in (units, {u for u, form in units.items() if form == 'cube'}, gathers, sampled & gathers, whole)]
    header += masks
    if fragment:
        places, at = {}, 5
        for instruction in instructions:
            if instruction[0] == 71 and instruction[2] == 30:
                places[instruction[1]] = at + 3
            at += len(instruction)
        header.append(len(interface))
        for slot, linear, variable in interface:
            header += [2 * slot + linear, places[variable]]
    else:
        header += [len(module.attributes), *module.attributes, int(('block', VERTEX_BUFFER) in module.sources)]
    output = bytearray()
    for number in header + [module.bound, len(instructions)]:
        leb(output, number)
    for instruction in instructions:
        leb(output, instruction[0])
        leb(output, len(instruction))
        for operand in instruction[1:]:
            leb(output, operand)
    return bytes(output)


def run_blocks(module, blocks, outside):
    """Forward branches as a counter: block i runs unless a taken branch set `next` beyond it, so every block is one
    plain selection. Registers live in variables between blocks."""
    graph = module.graph
    uint, boolean = module.type('uint'), module.type('bool')
    module.registers = {}
    states = []
    for index, (body, condition, target) in enumerate(blocks):
        def before(name, number, index=index):
            if name == 'sa':
                return outside(name, number)
            module.registers.setdefault((name, number), None)
            return graph.make('variable', (name, number), index)
        state = State(graph, before)
        for line in body:
            state.statement(line)
        for key in state.values:
            if key[0] != 'sa':
                module.registers.setdefault(key, None)
        if condition:
            state.current('p', condition[0])
        states.append(state)
    kills = any(state.killed is not None for state in states)
    keys = list(module.registers)
    header, tail = module.code, []
    module.code = []
    for key in keys:
        variable = module.registers[key] = module.new()
        header.append((59, module.pointer(7, boolean if key[0] == 'p' else uint), variable, 7))
    following, dead = module.new(), module.new()
    header += [(59, module.pointer(7, uint), following, 7), (59, module.pointer(7, boolean), dead, 7)]
    for key in keys:
        module.code.append((62, module.registers[key], module.value(outside(*key))))
    module.code += [(62, following, module.word(0)), (62, dead, module.value(graph.make('false')))]
    for index, ((body, condition, target), state) in enumerate(zip(blocks, states)):
        run, after = module.new(), module.new()
        test = module.emit(178, boolean, module.emit(61, uint, following), module.word(index))
        module.code += [(247, after, 0), (250, test, run, after), (248, run)]
        module.memo = {}
        stores = [(module.registers[key], module.value(value)) for key, value in state.values.items() if key[0] != 'sa']
        if state.killed is not None:
            stores.append((dead, module.emit(166, boolean, module.emit(61, boolean, dead), module.value(state.killed))))
        if target is not None:
            goal = module.word(target)
            if condition:
                taken = module.value(state.current('p', condition[0]))
                here = module.word(0)
                goal = module.emit(169, uint, taken, *((here, goal) if condition[1] else (goal, here)))
            stores.append((following, goal))
        module.code += [(62, *store) for store in stores]
        module.code += [(249, after), (248, after)]
        module.memo = {}
    module.code = header + module.code
    if not kills:
        return None
    node = graph.make('dead')
    module.memo[node] = module.emit(61, boolean, dead)
    return node


def leb(output, number):
    while number > 127:
        output.append(number & 127 | 128)
        number >>= 7
    output.append(number)


def expand(blob):
    """The SPIR-V words of `program`'s bytes, as the runtime expands them, for tests and offline checks."""
    at = 0

    def number():
        nonlocal at
        value = shift = 0
        while True:
            byte = blob[at]
            at += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    fragment = number()
    for _ in range(5):
        number()
    for _ in range(number() * (2 if fragment else 1)):
        number()
    if not fragment:
        number()
    words = [MAGIC, VERSION, 0, number(), 0]
    for _ in range(number()):
        opcode, length = number(), number()
        words.append(length << 16 | opcode)
        words += [number() for _ in range(length - 1)]
    if at != len(blob):
        raise Unsupported('trailing bytes after a SPIR-V module')
    return struct.pack(f'<{len(words)}I', *words)
