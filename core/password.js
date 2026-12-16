import { MAX_PASSWORD_UTF8_BYTES, MIN_PASSWORD_ENTROPY_BITS } from './constants.js';
import { SumiFormatError, SumiLimitError, WeakPasswordError } from './errors.js';
import { getRandomBytes, utf8Encode, zeroize } from './bytes.js';
import { WORDLIST, WORDLIST_SET, WORDLIST_SIZE } from './wordlist.js';

const BITS_PER_WORD = Math.log2(WORDLIST_SIZE);
const UNBIASED_UINT16_LIMIT = Math.floor(65536 / WORDLIST_SIZE) * WORDLIST_SIZE;
const SINGLE_ROOT_PATTERN_MAX_BITS = 30;
const SINGLE_ROOT_WITH_AFFIX_MAX_BITS = 34;

/**
 * Compact built-in offline weak-password & root dictionary (normalized lowercase ASCII / CJK).
 * Covers:
 *   1. Multilingual "password" / "secret" / "welcome" / login terms (EN, DE, FR, ES, PT, IT, NL, PL, SV, NO, DA, CS, HU, FI, TR, ID, VI, JA/KO romaji)
 *   2. Seasons, months (incl. major European cognates), weekdays, and major holidays
 *   3. Common geographic & city names (Taiwan cities/counties, East Asia, global capitals & regions)
 *   4. Common English given names & English/East-Asian romanized surnames
 *   5. High-frequency Chinese pinyin phrases & numeric homophones (woaini, 5201314, 1314520, etc.)
 *   6. Classic breach / cracking wordlist roots (troubador, abc123, keyboard walks, common words)
 */
const RAW_ALPHA_WEAK_ROOTS = `
password passphrase passcode passwort kennwort geheim geheimnis schlussel schluessel benutzer anmelden willkommen
motdepasse bienvenue securite utilisateur connexion bonjour chateau soleil amour jetaime
contrasena clave secreto usuario acceso bienvenido corazon tequiero teamo
senha segredo bemvindo coracao euamo parolachiave segreto utente benvenuto amore buongiorno tiamo
wachtwoord welkom gebruiker haslo sekret kocham losenord passord adgangskode hemmelig velkommen
heslo tajemstvi jelszo titok salasana tervetuloa sifre parola gizli merhaba seviyorum
katasandi sandi rahasia selamat sayang cinta matkhau bimat xinchao anhyeuem emyeuanh
pasuwado himitsu aishiteru aisiteru arigato arigatou konnichiwa sayonara ohayou ganbatte
bimilbeonho saranghae sarang annyeong parol privet lyubov

spring summer autumn fall winter season seasonal
january february march april june july august september october november december
januar februar marz juni juli oktober dezember
janvier fevrier avril juillet septembre octobre novembre decembre
enero febrero marzo abril junio julio agosto septiembre octubre noviembre diciembre
monday tuesday wednesday thursday friday saturday sunday weekend weekday
holiday christmas xmas halloween easter valentine valentines newyear thanksgiving birthday

taiwan taiwanese formosa taipei newtaipei taichung tainan kaohsiung taoyuan hsinchu keelung
chiayi changhua nantou yunlin miaoli yilan hualien taitung pingtung penghu kinmen matsu
tamsui danshui beitou xinyi daan zhongshan banqiao zhongli zhubei fengyuan lukang kenting alishan taroko
taibei taizhong gaoxiong jilong taidong xinbei xinzhu jiayi zhanghua pingdong
china chinese beijing shanghai shenzhen guangzhou chengdu chongqing hangzhou nanjing wuhan
tianjin suzhou qingdao xiamen fuzhou dongguan suzhou hongkong macau macao
japan japanese tokyo osaka kyoto yokohama nagoya sapporo fukuoka kobe okinawa hokkaido
korea korean seoul busan incheon singapore malaysia kualalumpur penang thailand bangkok phuket
vietnam hanoi saigon philippines manila indonesia jakarta bali india mumbai delhi bangalore
asia asian europe european africa america american unitedstates canada canadian toronto vancouver montreal ottawa
mexico brazil argentina chile colombia peru
england english britain british unitedkingdom london manchester liverpool oxford cambridge scotland ireland dublin
france french paris lyon marseille germany german berlin munich muenchen hamburg frankfurt cologne
italy italian rome roma milan milano venice florence naples spain spanish madrid barcelona
portugal lisbon netherlands dutch amsterdam belgium brussels switzerland swiss zurich geneva
austria vienna poland warsaw sweden stockholm norway oslo denmark copenhagen finland helsinki
greece athens turkey istanbul russia russian moscow ukraine australia australian sydney melbourne brisbane
newzealand auckland newyork brooklyn california losangeles hollywood sanfrancisco chicago boston
seattle texas houston dallas austin florida miami orlando atlanta lasvegas vegas hawaii washington
virginia colorado denver detroit philadelphia

jennifer jessica amanda ashley sarah stephanie melissa nicole elizabeth heather tiffany michelle
amber megan rachel kimberly christina lauren crystal brittany rebecca laura danielle emily
samantha angela erin kelly sara lisa katherine catherine andrea jamie mary erica courtney
kristen shannon lindsey lindsay katie alicia monica allison vanessa maria kathryn natalie
holly julie anna tara victoria hannah jacqueline kristin christine stacey brooke cassandra
brandy chelsea cynthia veronica melanie kathleen diana alexandra valerie patricia linda
barbara susan margaret dorothy nancy karen betty helen sandra donna carol ruth sharon
deborah shirley emma olivia sophia sophie isabella charlotte amelia evelyn abigail harper
madison scarlett grace chloe camila penelope riley layla lillian nora zoey mila aubrey
lily addison eleanor stella leah hazel violet aurora savannah audrey bella claire skylar
lucy caroline elena ariana gabriella alice madelyn ruby hailey valentina sadie lydia
alexa josephine julia vivian kaylee madeline clara melody mackenzie jade isabelle
wendy cindy jenny mandy sandy candy becky vicky nikki cathy kathy irene elaine yvonne
sylvia gloria esther joyce janet joan jean anne annie bonnie connie debbie peggy paula
wanda martha frances teresa theresa cheryl denise tammy tracy robin dawn leslie stacy
gina tina dana carla charlene darlene marlene eileen colleen maureen annette suzanne joanne diane

michael christopher matthew joshua david james daniel robert john joseph jason justin
andrew ryan william brian brandon jonathan nicholas anthony eric adam kevin thomas
steven timothy richard jeremy jeffrey kyle benjamin charles mark jacob stephen patrick
sean zachary nathan travis paul scott dustin gregory kenneth jose tyler jesse alexander
bradley bryan shawn seth cody chad derek donald edward george ronald larry gary frank
raymond jack dennis jerry aaron henry douglas peter walter noah christian keith roger
terry gerald harold austin carl arthur lawrence dylan jordan casey billy bruce gabriel
logan albert willie alan juan wayne elijah randy vincent ralph eugene russell bobby
mason philip phillip louis harry lucas liam oliver ethan aiden jackson sebastian mateo
owen theodore wyatt luke jayden levi isaac julian lincoln hunter caleb isaiah connor
landon adrian asher cameron carter colton cooper dominic evan gavin hudson leonardo
miles nolan parker roman wesley xavier alex andy tony mike nick rick bill will phil
dave steve chris matt jeff greg brad fred hank jake pete josh zack zach ivan leon
marc marco mario luigi carlos miguel luis jorge pedro pablo diego sergio andres
fernando ricardo alejandro roberto eduardo francisco antonio manuel javier rafael
martin simon victor oscar felix hugo hector ruben boris vladimir dmitry sergey nikita
pierre henri laurent nicolas antoine julien hans klaus stefan markus andreas lukas jonas
kelvin calvin alvin edwin darwin marvin melvin curtis marcus julius craig colin glenn
ross todd troy wade dean dale neil noel joel cole shane clark grant brent kurt kirk karl claude

smith johnson williams brown jones garcia miller davis rodriguez martinez hernandez lopez
gonzalez wilson anderson taylor moore martin thompson white harris lewis robinson walker
perez hall young allen sanchez wright king green baker adams nelson hill ramirez campbell
mitchell roberts phillips evans turner torres collins edwards stewart flores morris nguyen
murphy rivera cook rogers morgan peterson reed bailey gomez howard ward richardson watson
brooks chavez wood bennett gray mendoza ruiz hughes price alvarez castillo sanders patel
myers foster jimenez chen wang zhang zhao huang zhou qian yang liang zheng feng jiang
shen tang deng peng zeng xiao tian dong yuan tsai chang cheng hsieh hung liao chao
chien chiang chuang chung hsiao hsiung suzuki tanaka watanabe takahashi yamamoto nakamura
kobayashi kato yoshida yamada sasaki yamaguchi matsumoto inoue kimura choi jung kang yoon

woaini aini woshishui nihao nihaoma xiexie baobei baobao qinqin qinaide laopo laogong
pengyou haopengyou kuaile xingfu jiayou chenggong facai gongxi gongxifacai zhaocai zhaocaijinbao
jixiang ruyi wanshiruyi pingan jiankang shunli meimei meinv shuaige gege didi jiejie
mama baba jiaren tiantian mingtian jintian zuotian yongyuan yiqie shijie zhongguo zhonghua
mima wodemima xinmima jiumima wangji wangjimima denglu zhuce ceshi guanli guanliyuan
xitong anquan diannao shouji wangluo gongsi bangong bangongshi xuexiao xuesheng laoshi
chuntian xiatian qiutian dongtian shengri shengrikuaile xinnian xinniankuaile zhongqiu
duanwu qingren aiqing youqing qinqing mengxiang ziyou weilai xiwang taiyang yueliang
xingxing tiankong dahai senlin meigui mudan yinghua

troubador troubadour correcthorse batterystaple correcthorsebatterystaple
qwerty qwertyuiop qwertz qwertzuiop azerty azertyuiop asdfgh asdfghjkl zxcvbn zxcvbnm
qazwsx qazxsw wsxedc qwer asdf zxcv abcd
letmein welcome admin administrator sysadmin webmaster postmaster hostmaster root superuser
operator manager director support service customer client member account profile
login logon signin signup register access portal default guest visitor anonymous
public private secret topsecret confidential classified internal external master primary
backup archive restore recovery rescue emergency temp temporary changeme changeit
replace reset update upgrade install setup config configure settings options control
console terminal shell command system network internet intranet wireless wifi router
modem switch firewall gateway proxy server cluster cloud virtual docker kubernetes
linux ubuntu debian fedora centos redhat freebsd windows microsoft macbook iphone ipad
android samsung google apple amazon oracle postgres postgresql mysql mariadb mongodb
redis sqlite database storage github gitlab bitbucket jenkins python golang nodejs
javascript typescript security secure safety protect protection guardian shield defender
crypto bitcoin ethereum blockchain wallet trading finance banking payment invoice
billing salary budget money dollar dollars million billion fortune treasure
diamond diamonds crystal emerald sapphire platinum golden silver bronze
sumiseal sumiapps sumiscale sumiseed sumiform sumiframe sumiredact

iloveyou loveyou missyou kissyou love lover lovers lovely loving beloved romance romantic
passion forever always eternal eternity destiny promise together darling sweetie sweetheart
honey sugar angel angels goddess princess prince queen kingdom empire emperor knight
warrior paladin ranger archer wizard sorcerer witch magic magical miracle mystery legend
heroes champion champions victory winner winners leader captain general admiral soldier
marine spartan viking samurai shinobi ninja pirate pirates cowboy cowboys outlaw rebel
sniper killer assassin monster zombie vampire phantom ghost spirit shadow shadows darkness
midnight twilight eclipse sunrise sunset sunshine sunlight starlight moonlight rainbow
thunder lightning tornado typhoon tsunami volcano blizzard hurricane storm stormy breeze

dragon dragons phoenix griffin unicorn pegasus monkey monkeys gorilla tiger tigers leopard
panther cheetah jaguar cougar lion lions wolf wolves coyote bear bears panda koala
rabbit bunny kitten kitty kitties puppy puppies doggy doggie snoopy garfield scooby
mickey minnie goofy pluto bambi simba nemo stitch pikachu pokemon eevee charizard mewtwo
naruto sasuke sakura kakashi onepiece luffy zoro gundam totoro doraemon godzilla
batman superman spiderman ironman captainamerica wolverine deadpool avengers joker harley
gotham matrix starwars skywalker vader yoda startrek hobbit gandalf hogwarts potter
zelda nintendo playstation xbox minecraft fortnite roblox valorant overwatch warcraft
starcraft diablo skyrim fallout cyberpunk pacman tetris
eagle eagles falcon falcons hawk hawks raven ravens sparrow penguin dolphin dolphins
shark sharks whale octopus turtle cobra viper spider scorpion butterfly mustang bronco

football baseball basketball volleyball handball softball soccer tennis badminton cricket
rugby hockey golfing bowling boxing karate judo kungfu surfing skating skiing running
runner cycling swimming swimmer fishing camping hiking climbing fitness workout olympic
arsenal liverpool united juventus bayern lakers celtics warriors bulls yankees dodgers
ferrari lamborghini porsche maserati bugatti mclaren bentley mercedes volkswagen toyota
lexus honda nissan mazda subaru mitsubishi hyundai volvo tesla corvette camaro charger
challenger wrangler ducati yamaha kawasaki

coffee espresso matcha latte cappuccino smoothie whiskey tequila vodka cocktail
chocolate vanilla caramel cookie cookies cupcake muffin pancake waffle donut pizza burger
noodle noodles ramen sushi sashimi tempura kimchi tacos burrito cheese butter peanut
almond walnut coconut banana bananas apples orange oranges mango peach cherry cherries
strawberry blueberry raspberry pineapple watermelon lemon lemonade melon grape grapes
flower flowers blossom rose roses tulip orchid jasmine lotus daisy sunflower lavender
garden forest jungle meadow valley canyon mountain mountains island islands beach beaches
ocean oceans pacific atlantic river harbor desert planet planets galaxy universe cosmos
comet meteor mercury venus earth jupiter saturn uranus neptune apollo artemis athena olympus
purple yellow green black crimson scarlet maroon indigo magenta turquoise ivory ebony
music melody harmony rhythm symphony concert guitar piano violin drums drummer trumpet
singer dancer dancing artist writer author cinema movie movies camera photo photos
beatles nirvana metallica coldplay eminem

family parent parents mother mommy father daddy papa sister sisters brother brothers
cousin grandma grandpa husband wifey baby babies child children friend friends bestfriend
school college campus academy university harvard stanford student students teacher
professor doctor nurse lawyer engineer pilot driver worker office company business
project projects product market global world worldwide hello helloworld goodbye
thanks thankyou please sorry whatever nothing something everything anything everyone
somebody nobody freedom liberty justice peace peaceful heaven paradise blessed blessing
prayer church temple wisdom courage strength power powerful energy future dream dreams
dreamer believe believer success lucky happy happiness smile smiling laugh beauty
beautiful pretty gorgeous handsome awesome amazing wonder wonderful fantastic perfect
special unique simple classic modern digital online offline mobile laptop desktop tablet
folder document documents report reports record records sample example test testing tester
pass user username host mail work home game play boss cool good best free open
fuck fucker fucking fuckyou fuckoff motherfucker shit bullshit bitch bitches asshole bastard sexy
`;

const RAW_NON_ALPHA_WEAK_ROOTS = `
5201314 1314520 5211314 1314521 520520 13141314 3344520 5203344 7758258 7758521 1314
168168 168888 888888 88888888 666666 66666666 999999 777777 555555 444444 333333 222222 111111 000000
123456 1234567 12345678 123456789 1234567890 0123456789 0987654321 987654321 9876543210 654321 543210
123123 123321 112233 11223344 121212 102030 147258 147258369 258369 147852 159357 159753 357951 789456 456789
abc123 abcd1234 abc12345 abc123456 qwer1234 1234qwer qwerty123 asdf1234 1234asdf zxcv1234
1qaz2wsx qazwsx123 a123456 a12345678 aa123456 qq123456 passw0rd p@ssword p@ssw0rd trustno1 mot2passe
密碼 密码 我的密碼 我的密码 我愛你 我爱你 管理員 管理员 測試 测试
生日快樂 生日快乐 新年快樂 新年快乐 恭喜發財 恭喜发财 萬事如意 万事如意
パスワード ひみつ 비밀번호 사랑해
`;

const CORE_SHORT_WEAK_ROOTS = new Set([
  'pass',
  'test',
  'user',
  'root',
  'love',
  'aini',
  'mima',
  'fuck',
  'shit',
  'baby',
  'qwer',
  'asdf',
  'zxcv',
  'abcd',
  'host',
  'mail',
  'work',
  'home',
  'game',
  'play',
  'king',
  'star',
  'boss',
  'cool',
  'good',
  'best',
  'free',
  'safe',
  'open',
]);

const ALPHA_WEAK_ROOT_LIST = Object.freeze(
  Array.from(
    new Set(
      RAW_ALPHA_WEAK_ROOTS.trim()
        .split(/\s+/)
        .filter((w) => /^[a-z]{4,}$/.test(w)),
    ),
  ),
);

const NON_ALPHA_WEAK_ROOT_LIST = Object.freeze(
  Array.from(new Set(RAW_NON_ALPHA_WEAK_ROOTS.trim().split(/\s+/).filter(Boolean))),
);

const ALL_WEAK_ROOTS_SET = new Set([...ALPHA_WEAK_ROOT_LIST, ...NON_ALPHA_WEAK_ROOT_LIST]);

/**
 * Length-bucketed canonical Leet index (`l -> i` folded) for O(N * maxRootLen) dictionary matching.
 * Avoids O(|D| * N) linear scans regardless of dictionary size.
 * @type {Map<number, Map<string, string[]>>}
 */
const ALPHA_ROOTS_BY_LEN = new Map();
/** @type {Map<number, Set<string>>} */
const NON_ALPHA_ROOTS_BY_LEN = new Map();
let MAX_DICT_ROOT_LEN = 0;

for (const root of ALPHA_WEAK_ROOT_LIST) {
  const len = root.length;
  if (len > MAX_DICT_ROOT_LEN) MAX_DICT_ROOT_LEN = len;
  let bucket = ALPHA_ROOTS_BY_LEN.get(len);
  if (!bucket) {
    bucket = new Map();
    ALPHA_ROOTS_BY_LEN.set(len, bucket);
  }
  const canonicalKey = root.replace(/l/g, 'i');
  const list = bucket.get(canonicalKey);
  if (list) list.push(root);
  else bucket.set(canonicalKey, [root]);
}

for (const root of NON_ALPHA_WEAK_ROOT_LIST) {
  const chars = Array.from(root);
  const len = chars.length;
  if (len > MAX_DICT_ROOT_LEN) MAX_DICT_ROOT_LEN = len;
  let set = NON_ALPHA_ROOTS_BY_LEN.get(len);
  if (!set) {
    set = new Set();
    NON_ALPHA_ROOTS_BY_LEN.set(len, set);
  }
  set.add(root);
}

const COMMON_WEAK_AFFIXES = new Set([
  'my',
  'the',
  'new',
  'old',
  'our',
  'his',
  'her',
  'its',
  'vip',
  'pro',
  'app',
  'dev',
  'adm',
  'usr',
  'sys',
  'web',
  'net',
  'top',
  'one',
  'big',
  'hot',
  'bad',
  'good',
  'best',
  'real',
  'safe',
  'free',
  'super',
  'ultra',
  'cyber',
  'local',
  'home',
  'work',
]);

const KEYBOARD_ROWS = [
  '01234567890',
  '1234567890',
  '`1234567890-=',
  '~!@#$%^&*()_+',
  'abcdefghijklmnopqrstuvwxyz',
  'qwertyuiop',
  'asdfghjkl;',
  'zxcvbnm,./',
  '!@#$%^&*()_+',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/',
  '1qazxsw23edcvfr45tgbnhy67ujm,ki89ol./;p0',
  'zaq12wsxcde34rfvbgt56yhnmju78ik,lom90p;/',
  'qazwsxedcrfvtgbyhnujmikolp',
  '1q2w3e4r5t6y7u8i9o0p',
  'q1w2e3r4t5y6u7i8o9p0',
  'a1b2c3d4e5f6g7h8i9j0',
  '1a2b3c4d5e6f7g8h9i0j',
];

const CLASSIC_ANCHOR_TRIPLES = new Set([
  'abc',
  'cba',
  'xyz',
  'zyx',
  'qwe',
  'ewq',
  'asd',
  'dsa',
  'zxc',
  'cxz',
  'qaz',
  'zaq',
  'wsx',
  'xsw',
  'edc',
  'cde',
]);

const STEP_ROWS = [
  '01234567890',
  '1234567890',
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  '!@#$%^&*()_+',
];

const SHIFTED_KEY_MAP = {
  '~': '`',
  '!': '1',
  '@': '2',
  '#': '3',
  '$': '4',
  '%': '5',
  '^': '6',
  '&': '7',
  '*': '8',
  '(': '9',
  ')': '0',
  '_': '-',
  '+': '=',
  ':': ';',
  '<': ',',
  '>': '.',
  '?': '/',
};

const SPECIAL_LATIN_FOLD = {
  '\u0142': 'l',
  '\u0141': 'l',
  '\u00f8': 'o',
  '\u00d8': 'o',
  '\u0111': 'd',
  '\u0110': 'd',
  '\u00f0': 'd',
  '\u00d0': 'd',
  '\u0127': 'h',
  '\u0126': 'h',
  '\u0131': 'i',
  '\u0167': 't',
  '\u0166': 't',
};

const LEET_CANONICAL_KEY_MAP = {
  '@': 'a',
  '4': 'a',
  '8': 'b',
  '3': 'e',
  '6': 'g',
  '9': 'g',
  '0': 'o',
  '$': 's',
  '5': 's',
  '7': 't',
  '+': 't',
  '2': 'z',
  '1': 'i',
  '!': 'i',
  '|': 'i',
};

function unshiftKeyboardChar(chLower) {
  return SHIFTED_KEY_MAP[chLower] || chLower;
}

function expandLatinLigatures(str) {
  if (!/[\u00df\u1e9e\u00e6\u00c6\u0153\u0152\u00fe\u00de]/.test(str)) {
    return str;
  }
  return str
    .replace(/\u00df/g, 'ss')
    .replace(/\u1e9e/g, 'SS')
    .replace(/\u00e6/g, 'ae')
    .replace(/\u00c6/g, 'AE')
    .replace(/\u0153/g, 'oe')
    .replace(/\u0152/g, 'OE')
    .replace(/\u00fe/g, 'th')
    .replace(/\u00de/g, 'TH');
}

/**
 * Folds an ASCII or accented Latin letter to its lowercase ASCII base letter ('a'..'z'),
 * or returns '' if `ch` is not a Latin alphabetic character.
 */
function foldLatinLetter(ch) {
  const cp = ch.codePointAt(0);
  if (cp >= 0x61 && cp <= 0x7a) return ch;
  if (cp >= 0x41 && cp <= 0x5a) return String.fromCharCode(cp + 32);
  if (cp < 0x00c0 || (cp > 0x024f && (cp < 0x1e00 || cp > 0x1eff))) return '';
  if (SPECIAL_LATIN_FOLD[ch]) return SPECIAL_LATIN_FOLD[ch];
  const base = ch
    .normalize('NFD')
    .replace(/[\u0300-\u036f]+/g, '')
    .toLowerCase();
  return base.length === 1 && base >= 'a' && base <= 'z' ? base : '';
}

function isUpperLetter(ch) {
  const cp = ch.codePointAt(0);
  if (cp >= 0x41 && cp <= 0x5a) return true;
  if (cp < 0x00c0 || cp > 0x1eff) return false;
  return ch !== ch.toLowerCase() && ch === ch.toUpperCase();
}

/**
 * Unbiased sampling of `wordCount` words from the 7,776-word built-in wordlist using WebCrypto CSPRNG
 * with rejection sampling (`uint16 < 62208`, zero modulo bias).
 *
 * @param {number} [wordCount=6]
 * @param {{ separator?: string, _testRandom?: ((len: number) => Uint8Array) | null }} [options]
 * @returns {string}
 */
export function generatePassphrase(wordCount = 6, options = {}) {
  if (!Number.isInteger(wordCount) || wordCount < 4 || wordCount > 24) {
    throw new RangeError('通行片語詞數必須介於 4 至 24 之間');
  }
  const separator = options.separator ?? '-';
  const rng = options._testRandom || null;
  const words = [];

  while (words.length < wordCount) {
    const buf = getRandomBytes(16, rng);
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    for (let offset = 0; offset < 16 && words.length < wordCount; offset += 2) {
      const candidate = view.getUint16(offset, false);
      if (candidate < UNBIASED_UINT16_LIMIT) {
        words.push(WORDLIST[candidate % WORDLIST_SIZE]);
      }
    }
    buf.fill(0);
  }

  return words.join(separator);
}

function leetOrFoldedMatchesLetter(foldedAlpha, rawLower, targetLetter) {
  if (foldedAlpha !== '') {
    return foldedAlpha === targetLetter;
  }
  switch (targetLetter) {
    case 'a':
      return rawLower === '@' || rawLower === '4';
    case 'b':
      return rawLower === '8';
    case 'e':
      return rawLower === '3';
    case 'g':
      return rawLower === '9' || rawLower === '6';
    case 'i':
      return rawLower === '1' || rawLower === '!';
    case 'l':
      return rawLower === '1' || rawLower === '|' || rawLower === '!';
    case 'o':
      return rawLower === '0';
    case 's':
      return rawLower === '$' || rawLower === '5';
    case 't':
      return rawLower === '7' || rawLower === '+';
    case 'z':
      return rawLower === '2';
    default:
      return false;
  }
}

function isAsciiLetter(ch) {
  const cp = ch.codePointAt(0);
  return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}

function isAsciiUpper(ch) {
  const cp = ch.codePointAt(0);
  return cp >= 0x41 && cp <= 0x5a;
}

function isAsciiDigit(ch) {
  const cp = ch.codePointAt(0);
  return cp >= 0x30 && cp <= 0x39;
}

function isStepRelation(c1, c2, step) {
  const cp1 = c1.codePointAt(0);
  const cp2 = c2.codePointAt(0);
  const sameAlphaCase =
    (isAsciiLetter(c1) && isAsciiLetter(c2) && isAsciiUpper(c1) === isAsciiUpper(c2)) ||
    (isAsciiDigit(c1) && isAsciiDigit(c2)) ||
    (cp1 > 0x7f && cp2 > 0x7f);
  if (sameAlphaCase && cp2 - cp1 === step) {
    return true;
  }
  if (isAsciiLetter(c1) && isAsciiLetter(c2) && isAsciiUpper(c1) !== isAsciiUpper(c2)) {
    return false;
  }
  const l1 = c1.toLowerCase();
  const l2 = c2.toLowerCase();
  for (const row of STEP_ROWS) {
    const idx = row.indexOf(l1);
    if (idx !== -1 && idx + step >= 0 && idx + step < row.length && row[idx + step] === l2) {
      return true;
    }
  }
  return false;
}

function computePoolSize(chars) {
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSeparatorSymbol = false;
  let hasOtherAsciiSymbol = false;
  let hasAccentedLatin = false;
  let totalNonAsciiChars = 0;
  const wideNonAsciiSet = new Set();
  const distinctChars = new Set();

  for (const ch of chars) {
    distinctChars.add(ch);
    const cp = ch.codePointAt(0);
    if (cp >= 0x61 && cp <= 0x7a) hasLower = true;
    else if (cp >= 0x41 && cp <= 0x5a) hasUpper = true;
    else if (cp >= 0x30 && cp <= 0x39) hasDigit = true;
    else if (ch === '-' || ch === '_' || ch === '.' || ch === ' ') hasSeparatorSymbol = true;
    else if (cp >= 0x20 && cp <= 0x7e) hasOtherAsciiSymbol = true;
    else if (cp > 0x7f) {
      totalNonAsciiChars++;
      if (foldLatinLetter(ch) !== '') {
        hasAccentedLatin = true;
      } else {
        wideNonAsciiSet.add(ch);
      }
    }
  }

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasOtherAsciiSymbol) poolSize += 33;
  else if (hasSeparatorSymbol) poolSize += 4;
  if (hasAccentedLatin) poolSize += 16;
  if (wideNonAsciiSet.size > 0) {
    poolSize += Math.min(256, Math.max(32, wideNonAsciiSet.size * 24));
  }
  if (poolSize === 0) poolSize = 1;
  return {
    poolSize,
    distinctChars,
    distinctNonAsciiCount: wideNonAsciiSet.size,
    totalNonAsciiChars,
  };
}

function compressSequentialAndRepeatedPatterns(str) {
  const chars = Array.from(str);
  if (chars.length === 0) return 0;
  if (chars.length <= 2) {
    if (chars.length === 2 && chars[0].toLowerCase() === chars[1].toLowerCase()) {
      return 1.35;
    }
    return chars.length;
  }
  const lowerChars = chars.map((c) => c.toLowerCase());
  const unshiftedChars = lowerChars.map(unshiftKeyboardChar);
  let effectiveCount = 0;

  let i = 0;
  while (i < chars.length) {
    let repLen = 1;
    while (i + repLen < chars.length && lowerChars[i + repLen] === lowerChars[i]) {
      repLen++;
    }
    if (repLen >= 3) {
      effectiveCount += 1.5;
      i += repLen;
      continue;
    }

    const remLen = chars.length - i;
    const maxPeriod = Math.floor((remLen + 1) / 2);
    let bestRepeatSpan = 0;
    let bestPeriod = 0;
    for (let p = 2; p <= maxPeriod; p++) {
      let span = p;
      while (i + span < chars.length && lowerChars[i + span] === lowerChars[i + (span % p)]) {
        span++;
      }
      const fullRepeats = Math.floor(span / p);
      const hasTrailingPartialRepeat = span === remLen && span >= p + 3 && p >= 4;
      const covered = hasTrailingPartialRepeat ? span : fullRepeats * p;
      if ((fullRepeats >= 2 || hasTrailingPartialRepeat) && covered >= 4 && covered > bestRepeatSpan) {
        bestRepeatSpan = covered;
        bestPeriod = p;
      }

      for (const step of [1, -1]) {
        let stepSpan = p;
        let steppedPositions = 0;
        while (i + stepSpan < chars.length) {
          const prevCh = chars[i + stepSpan - p];
          const curCh = chars[i + stepSpan];
          if (isStepRelation(prevCh, curCh, step)) {
            steppedPositions++;
            stepSpan++;
          } else if (
            (prevCh === '-' || prevCh === '_' || prevCh === '.' || prevCh === ' ') &&
            curCh === prevCh
          ) {
            stepSpan++;
          } else {
            break;
          }
        }
        const stepFullRepeats = Math.floor(stepSpan / p);
        const stepCovered = stepFullRepeats * p;
        if (stepFullRepeats >= 2 && steppedPositions >= 2 && stepCovered >= 4 && stepCovered > bestRepeatSpan) {
          bestRepeatSpan = stepCovered;
          bestPeriod = p;
        }
      }
    }
    if (bestRepeatSpan >= 4) {
      const unitStr = chars.slice(i, i + bestPeriod).join('');
      let unitCompressed = compressSequentialAndRepeatedPatterns(unitStr);
      if (bestPeriod === 3 && unitCompressed > 1.8) {
        const u0 = lowerChars[i];
        const u1 = lowerChars[i + 1];
        const u2 = lowerChars[i + 2];
        if (
          (isStepRelation(u0, u1, 1) && isStepRelation(u1, u2, 1)) ||
          (isStepRelation(u0, u1, -1) && isStepRelation(u1, u2, -1))
        ) {
          unitCompressed = 1.6;
        }
      }
      effectiveCount += unitCompressed + 0.5;
      i += bestRepeatSpan;
      continue;
    }

    if (i + 3 < chars.length) {
      const firstDelta = chars[i + 1].codePointAt(0) - chars[i].codePointAt(0);
      if (firstDelta === 1 || firstDelta === -1) {
        let cpRun = 2;
        while (
          i + cpRun < chars.length &&
          chars[i + cpRun].codePointAt(0) - chars[i + cpRun - 1].codePointAt(0) === firstDelta
        ) {
          cpRun++;
        }
        if (cpRun >= 4) {
          effectiveCount += 1.5;
          i += cpRun;
          continue;
        }
      }
    }

    const remainingLower = lowerChars.slice(i).join('');
    const remainingUnshifted = unshiftedChars.slice(i).join('');
    let maxWalk = 0;
    for (const candidateRem of [remainingLower, remainingUnshifted]) {
      for (const row of KEYBOARD_ROWS) {
        const revRow = row.split('').reverse().join('');
        for (let len = Math.min(row.length, candidateRem.length); len >= 3; len--) {
          const sub = candidateRem.slice(0, len);
          if (row.includes(sub) || revRow.includes(sub)) {
            if (len > maxWalk) maxWalk = len;
            break;
          }
        }
      }
    }
    if (maxWalk >= 4) {
      effectiveCount += 1.5;
      i += maxWalk;
      continue;
    }
    const tri = remainingLower.slice(0, 3);
    if (maxWalk === 3 && (!/^[a-z]{3}$/.test(tri) || CLASSIC_ANCHOR_TRIPLES.has(tri))) {
      effectiveCount += 1.7;
      i += 3;
      continue;
    }

    if (repLen === 2) {
      effectiveCount += 1.35;
      i += 2;
      continue;
    }

    effectiveCount += 1;
    i += 1;
  }

  return effectiveCount;
}

function estimateRawPatternEntropyBits(str) {
  const chars = Array.from(str);
  if (chars.length === 0) return 0;
  const { poolSize, distinctChars, distinctNonAsciiCount, totalNonAsciiChars } = computePoolSize(chars);
  const rawCompressed = compressSequentialAndRepeatedPatterns(str);
  const withoutSeparators = str.replace(/[-_.\s]+/g, '');
  const sepStrippedCompressed =
    withoutSeparators.length > 0 && withoutSeparators.length < str.length
      ? compressSequentialAndRepeatedPatterns(withoutSeparators) + 0.5
      : rawCompressed;
  const effectiveLen = Math.min(rawCompressed, sepStrippedCompressed);
  const diversityBoundedLen = Math.min(effectiveLen, distinctChars.size * 1.6 + 1);

  const fullChars = Math.min(diversityBoundedLen, 8);
  const midChars = Math.max(0, Math.min(diversityBoundedLen - 8, 12));
  const tailChars = Math.max(0, diversityBoundedLen - 20);
  const weightedChars = fullChars * 1.0 + midChars * 0.8 + tailChars * 0.6;

  if (totalNonAsciiChars === chars.length && distinctNonAsciiCount > 0 && chars.length <= 8) {
    return Math.min(38, weightedChars * 4.6);
  }

  return weightedChars * Math.log2(poolSize);
}

function isNaturalCaseOrBoundary4(foldedAlpha, isUpper, pos) {
  const atStart = pos === 0 || foldedAlpha[pos - 1] === '' || (isUpper[pos] && !isUpper[pos - 1]);
  const afterPos = pos + 4;
  const atEnd =
    afterPos >= foldedAlpha.length ||
    foldedAlpha[afterPos] === '' ||
    (isUpper[afterPos] && !isUpper[afterPos - 1]);

  let lowerLetters = 0;
  let upperLetters = 0;
  for (let k = 0; k < 4; k++) {
    if (foldedAlpha[pos + k] !== '') {
      if (isUpper[pos + k]) upperLetters++;
      else lowerLetters++;
    }
  }
  const totalLetters = lowerLetters + upperLetters;
  const naturalCase =
    upperLetters === 0 ||
    lowerLetters === 0 ||
    (upperLetters === 1 && isUpper[pos]);

  return naturalCase && (atStart || atEnd || totalLetters === 4);
}

/**
 * Excises calendar dates & years (`YYYY-MM-DD`, `YYYYMMDD`, `MMDDYYYY`, `DDMMYYYY`, `YYMMDD`,
 * `19xx`/`20xx`, and standalone 4-digit `MMDD`/`DDMM`) from a residual segment.
 */
function exciseDatesAndYears(segment) {
  let addedBits = 0;
  let working = segment;

  // 1. Separated full calendar dates (e.g. 2026-12-13, 1985/05/20, 12/25/2026, 25.12.1990)
  working = working.replace(
    /(?:(?:19|20)\d\d[-_./](?:0?[1-9]|1[0-2])[-_./](?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|1[0-2])[-_./](?:0?[1-9]|[12]\d|3[01])[-_./](?:19|20)\d\d|(?:0?[1-9]|[12]\d|3[01])[-_./](?:0?[1-9]|1[0-2])[-_./](?:19|20)\d\d)/g,
    () => {
      addedBits += 6.0;
      return ' ';
    },
  );

  // 2. Compact 8-digit calendar dates (YYYYMMDD, MMDDYYYY, DDMMYYYY)
  working = working.replace(
    /(?:(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19|20)\d\d|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d\d)/g,
    () => {
      addedBits += 6.0;
      return ' ';
    },
  );

  // 3. Standalone 6-digit YYMMDD dates
  working = working.replace(
    /(^|\D)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?=\D|$)/g,
    (_, lead) => {
      addedBits += 5.5;
      return `${lead} `;
    },
  );

  // 4. 4-digit calendar years (1900..2099)
  working = working.replace(/(?:19|20)\d\d/g, () => {
    addedBits += 4.0;
    return ' ';
  });

  // 5. Standalone 4-digit month/day dates (MMDD or DDMM, e.g. 0520, 1225, 0808)
  working = working.replace(
    /(^|\D)(?:(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2]))(?=\D|$)/g,
    (_, lead) => {
      addedBits += 4.5;
      return `${lead} `;
    },
  );

  return { working, addedBits };
}

/**
 * Finds embedded weak dictionary roots (supporting Latin diacritic folding, 1-to-1 Leet substitutions,
 * Chinese pinyin & numeric homophones, and CJK weak terms) in O(N * maxRootLen) time and computes a
 * conservative decomposed upper bound on entropy.
 *
 * Enforces `<= 30 bits` on any password structured as:
 *   [single dictionary root (with arbitrary case / diacritic / Leet variations)]
 *   + [calendar year / date / short 1..3-digit number]
 *   + [symbols / punctuation].
 */
function estimateWeakRootDecomposedBits(str) {
  const expanded = expandLatinLigatures(str);
  const chars = Array.from(expanded);
  const n = chars.length;
  if (n === 0) return null;

  const foldedAlpha = new Array(n);
  const isUpper = new Uint8Array(n);
  const lowerChar = new Array(n);
  const leetKeyChars = new Array(n);

  for (let i = 0; i < n; i++) {
    const ch = chars[i];
    const folded = foldLatinLetter(ch);
    foldedAlpha[i] = folded;
    isUpper[i] = isUpperLetter(ch) ? 1 : 0;
    const low = folded || ch.toLowerCase();
    lowerChar[i] = low;
    if (folded !== '') {
      leetKeyChars[i] = folded === 'l' ? 'i' : folded;
    } else {
      leetKeyChars[i] = LEET_CANONICAL_KEY_MAP[low] || '\0';
    }
  }

  const leetKeyStr = leetKeyChars.join('');
  const nonZeroLeetSpan = new Int32Array(n + 1);
  for (let i = n - 1; i >= 0; i--) {
    nonZeroLeetSpan[i] = leetKeyChars[i] === '\0' ? 0 : nonZeroLeetSpan[i + 1] + 1;
  }

  const used = new Uint8Array(n);
  const matchedRoots = new Set();
  const maxLen = Math.min(MAX_DICT_ROOT_LEN, n);

  for (let len = maxLen; len >= 2; len--) {
    const nonAlphaSet = NON_ALPHA_ROOTS_BY_LEN.get(len);
    const alphaBucket = len >= 4 ? ALPHA_ROOTS_BY_LEN.get(len) : undefined;
    if (!nonAlphaSet && !alphaBucket) continue;

    for (let pos = 0; pos <= n - len; pos++) {
      let overlap = false;
      for (let k = 0; k < len; k++) {
        if (used[pos + k]) {
          overlap = true;
          break;
        }
      }
      if (overlap) continue;

      if (nonAlphaSet) {
        const sub = lowerChar.slice(pos, pos + len).join('');
        if (nonAlphaSet.has(sub)) {
          const digitsOnly = /^[0-9]+$/.test(sub);
          const boundedDigitToken =
            !digitsOnly ||
            len >= 6 ||
            ((pos === 0 || !isAsciiDigit(chars[pos - 1])) &&
              (pos + len >= n || !isAsciiDigit(chars[pos + len])));
          if (boundedDigitToken) {
            for (let k = 0; k < len; k++) used[pos + k] = 1;
            matchedRoots.add(sub);
            continue;
          }
        }
      }

      if (alphaBucket && nonZeroLeetSpan[pos] >= len) {
        const candidates = alphaBucket.get(leetKeyStr.slice(pos, pos + len));
        if (!candidates) continue;

        let letterCount = 0;
        for (let k = 0; k < len; k++) {
          if (foldedAlpha[pos + k] !== '') letterCount++;
        }

        for (const root of candidates) {
          let exact = true;
          for (let k = 0; k < len; k++) {
            if (!leetOrFoldedMatchesLetter(foldedAlpha[pos + k], lowerChar[pos + k], root[k])) {
              exact = false;
              break;
            }
          }
          if (!exact) continue;

          let allowed = false;
          if (len >= 6) {
            allowed = true;
          } else if (len === 5) {
            allowed = letterCount >= 2;
          } else if (CORE_SHORT_WEAK_ROOTS.has(root)) {
            allowed = letterCount >= 1;
          } else {
            allowed = letterCount >= 3 && isNaturalCaseOrBoundary4(foldedAlpha, isUpper, pos);
          }

          if (allowed) {
            for (let k = 0; k < len; k++) used[pos + k] = 1;
            matchedRoots.add(root);
            break;
          }
        }
      }
    }
  }

  if (matchedRoots.size === 0) {
    return null;
  }

  const segments = [];
  let cur = '';
  let rawResidualHasLettersOrNonAscii = false;
  for (let idx = 0; idx < n; idx++) {
    if (used[idx]) {
      if (cur.length > 0) {
        segments.push(cur);
        cur = '';
      }
    } else {
      const ch = chars[idx];
      cur += ch;
      if (foldedAlpha[idx] !== '' || ch.codePointAt(0) > 0x7f) {
        rawResidualHasLettersOrNonAscii = true;
      }
    }
  }
  if (cur.length > 0) segments.push(cur);

  let bits = matchedRoots.size * 8.0;
  let affixCount = 0;
  let prefixRepeatOnly = true;
  const leftoverParts = [];

  for (const seg of segments) {
    const { working: afterDates, addedBits } = exciseDatesAndYears(seg);
    bits += addedBits;

    let working = afterDates.replace(/^[-_.\s]+|[-_.\s]+$/g, '');
    if (!working) continue;

    let changed = true;
    while (changed && working.length > 0) {
      changed = false;
      working = working.replace(/^[-_.\s]+|[-_.\s]+$/g, '');
      if (!working) break;
      if (COMMON_WEAK_AFFIXES.has(working.toLowerCase())) {
        bits += 3.5;
        affixCount++;
        working = '';
        break;
      }
      const lead = working.match(/^([a-zA-Z]{2,5})(?=[^a-zA-Z]|$)/);
      if (lead && COMMON_WEAK_AFFIXES.has(lead[1].toLowerCase())) {
        bits += 3.5;
        affixCount++;
        working = working.slice(lead[1].length);
        changed = true;
      }
      const trail = working.match(/(?:^|[^a-zA-Z])([a-zA-Z]{2,5})$/);
      if (trail && COMMON_WEAK_AFFIXES.has(trail[1].toLowerCase())) {
        bits += 3.5;
        affixCount++;
        working = working.slice(0, working.length - trail[1].length);
        changed = true;
      }
    }

    working = working.replace(/^[-_.\s]+|[-_.\s]+$/g, '');
    if (!working) continue;

    const workingLower = working.toLowerCase();
    if (
      /^[a-z]{3,}$/.test(workingLower) &&
      Array.from(matchedRoots).some((r) => r.startsWith(workingLower) || r.endsWith(workingLower))
    ) {
      bits += 2.0;
      continue;
    }

    if (/[a-zA-Z\u0080-\u{10ffff}]/u.test(working)) {
      prefixRepeatOnly = false;
    }
    leftoverParts.push(working);
  }

  const residual = leftoverParts.join('');
  if (residual.length > 0) {
    bits += estimateRawPatternEntropyBits(residual);
  }

  // Enforce hard cap (<= 30 bits) on:
  //   [single dictionary root + year/date/short digits + symbols + case/Leet variations]
  if (matchedRoots.size === 1 && prefixRepeatOnly) {
    let remainingDigits = 0;
    let hasUnexpectedChar = false;
    for (const ch of residual) {
      const cp = ch.codePointAt(0);
      if (cp >= 0x30 && cp <= 0x39) {
        remainingDigits++;
      } else if (
        (cp >= 0x41 && cp <= 0x5a) ||
        (cp >= 0x61 && cp <= 0x7a) ||
        cp > 0x7f
      ) {
        hasUnexpectedChar = true;
        break;
      }
    }
    if (!hasUnexpectedChar && remainingDigits <= 3) {
      if (!rawResidualHasLettersOrNonAscii && affixCount === 0) {
        bits = Math.min(bits, SINGLE_ROOT_PATTERN_MAX_BITS);
      } else if (affixCount <= 1) {
        bits = Math.min(bits, SINGLE_ROOT_WITH_AFFIX_MAX_BITS);
      }
    }
  }

  return bits;
}

/**
 * Conservatively estimates password / passphrase entropy in bits.
 * Deducts common dictionary roots, keyboard walks, character repetitions, and repeated words.
 * Rejects inputs whose NFC-normalized UTF-8 representation exceeds 1024 bytes immediately.
 *
 * @param {string} password
 * @returns {{
 *   bits: number,
 *   acceptable: boolean,
 *   minBits: number,
 *   isWordlistPassphrase: boolean,
 *   reason: string | null,
 * }}
 */
export function estimatePasswordEntropy(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return {
      bits: 0,
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: '請輸入密碼或產生 6 詞通行片語',
    };
  }

  if (password.length > MAX_PASSWORD_UTF8_BYTES * 4) {
    return {
      bits: 0,
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: `密碼 UTF-8 長度不得超過 ${MAX_PASSWORD_UTF8_BYTES} bytes`,
    };
  }

  const normalized = password.normalize('NFC');
  const utf8Bytes = utf8Encode(normalized);
  const utf8ByteLen = utf8Bytes.byteLength;
  zeroize(utf8Bytes);
  if (utf8ByteLen > MAX_PASSWORD_UTF8_BYTES) {
    return {
      bits: 0,
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: `密碼 UTF-8 長度不得超過 ${MAX_PASSWORD_UTF8_BYTES} bytes`,
    };
  }

  const trimmed = normalized.trim();
  if (trimmed.length === 0) {
    return {
      bits: 0,
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: '密碼不得全為空白字元',
    };
  }

  const codePoints = Array.from(trimmed);
  if (codePoints.length < 8) {
    const shortBits = Number(
      Math.min(32, estimateRawPatternEntropyBits(trimmed) * 0.65).toFixed(2),
    );
    return {
      bits: shortBits,
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: '密碼長度至少需 8 個字元（建議一鍵產生 6 詞隨機通行片語）',
    };
  }

  const lower = trimmed.toLowerCase();

  // 1. Multi-word passphrase drawn strictly from the 7,776-word built-in wordlist
  const wordTokens = lower.split(/[-_.\s]+/).filter(Boolean);
  if (wordTokens.length >= 2 && wordTokens.every((w) => WORDLIST_SET.has(w))) {
    const uniqueWords = new Set(wordTokens);
    const distinctCount = uniqueWords.size;
    const bits = Number((distinctCount * BITS_PER_WORD).toFixed(2));
    const acceptable = bits >= MIN_PASSWORD_ENTROPY_BITS;
    return {
      bits,
      acceptable,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: true,
      reason: acceptable ? null : '通行片語不重複單字數不足（建議至少 4～6 個隨機單字）',
    };
  }

  // 1b. Wordlist passphrase with attached or trailing digit/symbol tokens (e.g. 'able-ache-acid-1')
  {
    const rawTokens = trimmed.split(/[-_.\s]+/).filter(Boolean);
    const matchedWords = new Set();
    const extraResiduals = [];
    let hasOtherComplexToken = false;

    for (const tok of rawTokens) {
      const m = tok.match(/^([^a-zA-Z\u0080-\u{10ffff}]*)([a-zA-Z]+)([^a-zA-Z\u0080-\u{10ffff}]*)$/u);
      if (m && WORDLIST_SET.has(m[2].toLowerCase()) && m[1].length + m[3].length <= 6) {
        matchedWords.add(m[2].toLowerCase());
        if (m[1] || m[3]) extraResiduals.push(m[1] + m[3]);
      } else if (/^[^a-zA-Z\u0080-\u{10ffff}]+$/u.test(tok)) {
        extraResiduals.push(tok);
      } else {
        hasOtherComplexToken = true;
        break;
      }
    }

    if (!hasOtherComplexToken && matchedWords.size >= 2) {
      const baseWordBits =
        matchedWords.size >= 4
          ? matchedWords.size * BITS_PER_WORD
          : matchedWords.size * 11.5;
      let extraBits = 0;
      let resStr = extraResiduals.join('');
      resStr = resStr.replace(/(?:19|20)\d\d/g, () => {
        extraBits += 3.0;
        return '';
      });
      if (resStr.length > 0 && resStr.length <= 2) {
        extraBits += resStr.length * 1.5;
      } else if (resStr.length > 2) {
        const compressedRes = compressSequentialAndRepeatedPatterns(resStr);
        if (resStr.length <= 4 && compressedRes <= 2.8) {
          extraBits += 4.0;
        } else {
          extraBits += estimateRawPatternEntropyBits(resStr);
        }
      }
      const bits = Number((baseWordBits + extraBits).toFixed(2));
      const acceptable = bits >= MIN_PASSWORD_ENTROPY_BITS;
      return {
        bits,
        acceptable,
        minBits: MIN_PASSWORD_ENTROPY_BITS,
        isWordlistPassphrase: false,
        reason: acceptable ? null : '通行片語不重複單字數不足，附加短數字或符號無法有效補足熵值',
      };
    }
  }

  // 2. Exact common weak passwords (including diacritic-folded and separator-stripped forms)
  const foldedLower = Array.from(expandLatinLigatures(lower))
    .map((ch) => foldLatinLetter(ch) || ch)
    .join('');
  const compactLower = lower.replace(/[\s\-_.]+/g, '');
  const compactFolded = foldedLower.replace(/[\s\-_.]+/g, '');
  if (
    ALL_WEAK_ROOTS_SET.has(lower) ||
    ALL_WEAK_ROOTS_SET.has(compactLower) ||
    ALL_WEAK_ROOTS_SET.has(foldedLower) ||
    ALL_WEAK_ROOTS_SET.has(compactFolded)
  ) {
    const penaltyBits = Math.min(20, Math.max(4, compactFolded.length * 1.4));
    return {
      bits: Number(penaltyBits.toFixed(2)),
      acceptable: false,
      minBits: MIN_PASSWORD_ENTROPY_BITS,
      isWordlistPassphrase: false,
      reason: '包含常見弱密碼字根，極易遭 AI 字典猜測破解',
    };
  }

  // 3. Multi-word natural phrase with non-wordlist words: collapse duplicate tokens
  let candidateForScoring = trimmed;
  if (wordTokens.length >= 2) {
    const uniqueTokens = Array.from(new Set(wordTokens));
    if (uniqueTokens.length === 1 && wordTokens[0].length <= 10) {
      return {
        bits: Number(Math.min(22, wordTokens[0].length * 2.5).toFixed(2)),
        acceptable: false,
        minBits: MIN_PASSWORD_ENTROPY_BITS,
        isWordlistPassphrase: false,
        reason: '重複相同單字無法有效提升熵值',
      };
    }
    if (uniqueTokens.length < wordTokens.length) {
      const rawTokens = trimmed.split(/[-_.\s]+/).filter(Boolean);
      const seenLower = new Set();
      const dedupedRaw = [];
      for (const tok of rawTokens) {
        const lk = tok.toLowerCase();
        if (!seenLower.has(lk)) {
          seenLower.add(lk);
          dedupedRaw.push(tok);
        }
      }
      candidateForScoring = dedupedRaw.join('-');
    }
  }

  // 4. Conservative minimum across pattern-compressed entropy and weak-root/Leet decomposition
  const patternBits = estimateRawPatternEntropyBits(candidateForScoring);
  const compactTrimmed = trimmed.replace(/[-_.\s]+/g, '');
  const compactCandidate = candidateForScoring.replace(/[-_.\s]+/g, '');
  const decomposedCandidates = [
    estimateWeakRootDecomposedBits(compactCandidate),
    estimateWeakRootDecomposedBits(candidateForScoring),
  ];
  if (compactTrimmed !== compactCandidate) {
    decomposedCandidates.push(estimateWeakRootDecomposedBits(compactTrimmed));
  }

  let rawBits = patternBits;
  let hitWeakRoot = false;
  for (const cand of decomposedCandidates) {
    if (cand !== null && cand < rawBits) {
      rawBits = cand;
      hitWeakRoot = true;
    }
  }

  const bits = Number(Math.max(0, rawBits).toFixed(2));
  const acceptable = bits >= MIN_PASSWORD_ENTROPY_BITS;

  return {
    bits,
    acceptable,
    minBits: MIN_PASSWORD_ENTROPY_BITS,
    isWordlistPassphrase: false,
    reason: acceptable
      ? null
      : hitWeakRoot
        ? '包含常見弱密碼字根，極易遭 AI 字典猜測破解'
        : '密碼長度過短或結構過於規律，估計熵值低於 40 bits',
  };
}

/**
 * Enforces the hard < 40 bits password strength floor and <= 1024 B UTF-8 ceiling before encryption.
 *
 * @param {string} password
 * @param {number} [minBits=MIN_PASSWORD_ENTROPY_BITS]
 * @returns {ReturnType<typeof estimatePasswordEntropy>}
 */
export function assertPasswordStrength(password, minBits = MIN_PASSWORD_ENTROPY_BITS) {
  if (typeof password === 'string') {
    if (password.length > MAX_PASSWORD_UTF8_BYTES * 4) {
      throw new SumiLimitError(
        `密碼 UTF-8 長度不得超過 ${MAX_PASSWORD_UTF8_BYTES} bytes`,
        'ERR_PASSWORD_TOO_LONG',
      );
    }
    const utf8Bytes = utf8Encode(password.normalize('NFC'));
    const utf8Len = utf8Bytes.byteLength;
    zeroize(utf8Bytes);
    if (utf8Len > MAX_PASSWORD_UTF8_BYTES) {
      throw new SumiLimitError(
        `密碼 UTF-8 長度不得超過 ${MAX_PASSWORD_UTF8_BYTES} bytes`,
        'ERR_PASSWORD_TOO_LONG',
      );
    }
  }
  const result = estimatePasswordEntropy(password);
  if (!Number.isFinite(result.bits) || !result.acceptable || result.bits < minBits) {
    const safeBits = Number.isFinite(result.bits) ? result.bits : 0;
    throw new WeakPasswordError(safeBits, minBits, result.reason || '');
  }
  return result;
}

/**
 * Checks whether a proposed output `.senc` filename leaks any case-insensitive substring
 * (length >= 4) of the encryption password (Spec §3.3 rule 4).
 *
 * @param {string} outputFilename
 * @param {string} password
 * @returns {boolean}
 */
export function assertFilenameDoesNotLeakPassword(outputFilename, password) {
  if (typeof outputFilename !== 'string' || typeof password !== 'string') {
    return true;
  }
  const cleanName = outputFilename.normalize('NFC').toLowerCase();
  const cleanPw = password.normalize('NFC').toLowerCase();
  if (cleanPw.length < 4 || cleanName.length < 4) {
    return true;
  }
  for (let i = 0; i <= cleanPw.length - 4; i++) {
    const sub = cleanPw.slice(i, i + 4);
    if (sub.trim().length >= 4 && cleanName.includes(sub)) {
      throw new SumiFormatError(
        '輸出檔名不得包含密碼之連續字元片段，請更改輸出檔名',
        'ERR_FILENAME_PASSWORD_LEAK',
      );
    }
  }
  return true;
}
