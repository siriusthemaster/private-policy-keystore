
// SPDX-License-Identifier: MIT

pragma solidity ^0.8.25;

/// @title Groth16 verifier template.
/// @notice Supports verifying Groth16 proofs over BLS12-381 using EIP-2537 precompiles.
/// @dev Requires solc >= 0.8.25 (or >= 0.8.24 with --evm-version cancun) for mcopy,
/// and EIP-2537 precompiles (Pectra/Prague) at runtime.
contract Verifier {

    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();
    /// The commitment is invalid
    /// @dev This can mean that provided commitment points and/or proof of knowledge are not on their
    /// curves, that pairing equation fails, or that the commitment and/or proof of knowledge is not for the
    /// commitment key.
    error CommitmentInvalid();

    // Addresses of precompiles
    uint256 constant PRECOMPILE_MODEXP = 0x05;
    uint256 constant PRECOMPILE_BLS12_G1ADD = 0x0b;
    uint256 constant PRECOMPILE_BLS12_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_BLS12_PAIR = 0x0f;

    // BLS12-381 scalar field Fr order R.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = 10035956527595947379833906910851351524;
    uint256 constant ALPHA_X_LO = 102652610772466804435451702170305776484727528731402554575835925277977805557482;
    uint256 constant ALPHA_Y_HI = 17031751290001404046163370029296198632;
    uint256 constant ALPHA_Y_LO = 42514749568298352562067078780640537191450745532795706079541514667749730949624;

    // Groth16 beta point in G2 (negated)
    uint256 constant BETA_NEG_X_0_HI = 31121487625306220208272155977838228938;
    uint256 constant BETA_NEG_X_0_LO = 9131314251786715038496733998998377260631281508442874338294774733861167800147;
    uint256 constant BETA_NEG_X_1_HI = 29922619553558716369713881906211467325;
    uint256 constant BETA_NEG_X_1_LO = 39295577445125783826737659711493821524986696855767818205228380381814714850900;
    uint256 constant BETA_NEG_Y_0_HI = 20417864346837669274525613731583562834;
    uint256 constant BETA_NEG_Y_0_LO = 28798411906495089364036399985336497027247867952952568664225964945399713022858;
    uint256 constant BETA_NEG_Y_1_HI = 2454193225183483420734050441732691496;
    uint256 constant BETA_NEG_Y_1_LO = 13596052445788931513652320335139963901599349570043136317291532438970922822303;

    // Groth16 gamma point in G2 (negated)
    uint256 constant GAMMA_NEG_X_0_HI = 9558811579873092985732076999903031497;
    uint256 constant GAMMA_NEG_X_0_LO = 49858298623249063168273366511333815083406300910575227339818817218493895351001;
    uint256 constant GAMMA_NEG_X_1_HI = 24503773295508254018718546184987187513;
    uint256 constant GAMMA_NEG_X_1_LO = 16975479267643559321693233803516099414683104268353606507110064458721285830634;
    uint256 constant GAMMA_NEG_Y_0_HI = 27879950480784628813287231662868828827;
    uint256 constant GAMMA_NEG_Y_0_LO = 62304998986675677265382514231255953162222295111199356850713628070213922407084;
    uint256 constant GAMMA_NEG_Y_1_HI = 25998792708288668799474943104690505100;
    uint256 constant GAMMA_NEG_Y_1_LO = 98033998425662907151742492410958707831853122238118184607636658796076967009322;

    // Groth16 delta point in G2 (negated)
    uint256 constant DELTA_NEG_X_0_HI = 10066399176189897419652752857803598013;
    uint256 constant DELTA_NEG_X_0_LO = 90047139334174377508660270857294009377551835490972713519757568023513586971560;
    uint256 constant DELTA_NEG_X_1_HI = 20737022567348292317590895696651515178;
    uint256 constant DELTA_NEG_X_1_LO = 70337814950243416960690903801720307235732515814976552449897733037623354191767;
    uint256 constant DELTA_NEG_Y_0_HI = 26973478752262048336044132372609739180;
    uint256 constant DELTA_NEG_Y_0_LO = 83445965302676921772193285946906765912627249509896937848229440128146582678698;
    uint256 constant DELTA_NEG_Y_1_HI = 33466779064243769952302164147383686756;
    uint256 constant DELTA_NEG_Y_1_LO = 39239405933698452773804467695848446155780535795571007840401127032417526839208;
    // Pedersen G point in G2
    uint256 constant PEDERSEN_G_X_0_HI = 21961312229476654446505782108960406824;
    uint256 constant PEDERSEN_G_X_0_LO = 89951320121768525809857827608273079805512331025381888030503881036235530185838;
    uint256 constant PEDERSEN_G_X_1_HI = 11947920287446262705199573720383913866;
    uint256 constant PEDERSEN_G_X_1_LO = 99679343150966898828211644989435236685726092398083501681004419625742369004174;
    uint256 constant PEDERSEN_G_Y_0_HI = 3990643299150854553353469113780894446;
    uint256 constant PEDERSEN_G_Y_0_LO = 13256690079792524961939563426476143182784563958699478726741310665073094364156;
    uint256 constant PEDERSEN_G_Y_1_HI = 27342740333216574461140595809984979441;
    uint256 constant PEDERSEN_G_Y_1_LO = 353999636762365980033410777706268060824001335650423315290750809241523807632;

    // Pedersen GSigmaNeg point in G2
    uint256 constant PEDERSEN_GSIGMANEG_X_0_HI = 13807909561411255081900900083003331892;
    uint256 constant PEDERSEN_GSIGMANEG_X_0_LO = 56521701433049950490963978689078908244672760098760296918582906790622276033871;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_HI = 14663492584701513171578418233868110757;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_LO = 78423516822133267037899424030234899800912527183109721334973426745155059608133;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_HI = 19105741609853485999865530692789842055;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_LO = 62810709682738516587204312348459490066283030694709863369136477224350520188617;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_HI = 14151583564309368695021873065517124849;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_LO = 22924903153530084338262204621529770324879699730315261045627120810332181830489;

    // Constant and public input points
    uint256 constant CONSTANT_X_HI = 16668719487941617355991742822783377921;
    uint256 constant CONSTANT_X_LO = 98174493566076861837125072217709899915172986941078557179415984430235122819967;
    uint256 constant CONSTANT_Y_HI = 17907174218000234932102386281226765847;
    uint256 constant CONSTANT_Y_LO = 5273376640140595343139818826824168062102839401274752160448024702754238609096;
    uint256 constant PUB_0_X_HI = 9481932169056910597713415470887253089;
    uint256 constant PUB_0_X_LO = 16607136937804596665363988968727585588233022613144437214518544230981800952827;
    uint256 constant PUB_0_Y_HI = 8816019283277088995526097350733942071;
    uint256 constant PUB_0_Y_LO = 4541659416816313571993032937148357631160499519618115795717893601278046756209;
    uint256 constant PUB_1_X_HI = 24936281672097364972217494167852741119;
    uint256 constant PUB_1_X_LO = 46947432418621729606763817161565329587503292230649939210106428411991263671124;
    uint256 constant PUB_1_Y_HI = 26197411701442303955781196478250197007;
    uint256 constant PUB_1_Y_LO = 69371313236510940166598081121869444638208154969171969009562416046161496148960;
    uint256 constant PUB_2_X_HI = 5832018238121085319395782065682427899;
    uint256 constant PUB_2_X_LO = 103125638426453162580789865077519743160740089319524360640896260434601060710388;
    uint256 constant PUB_2_Y_HI = 20106531924149820040198946089071219202;
    uint256 constant PUB_2_Y_LO = 66928845780527393951238840445083313681680010773652156297071299375372051951834;
    uint256 constant PUB_3_X_HI = 21064508522169887650275033366843924269;
    uint256 constant PUB_3_X_LO = 82612615480776904574064945670239179172242970317527835195503708307445148232410;
    uint256 constant PUB_3_Y_HI = 2114919027153353439189254403890507639;
    uint256 constant PUB_3_Y_LO = 72999052057883813711670653983842039652070556532982997111051080204222227036652;
    uint256 constant PUB_4_X_HI = 9934498169187572066377007567948934373;
    uint256 constant PUB_4_X_LO = 9491464326232046264593900507122316050509716062313444500795379141342728693511;
    uint256 constant PUB_4_Y_HI = 19525830583659707486522945855961279808;
    uint256 constant PUB_4_Y_LO = 90035738101998736961916803550550374735037291890530916297504255440082296888777;
    uint256 constant PUB_5_X_HI = 19049147346304706812828888354833333208;
    uint256 constant PUB_5_X_LO = 95514469979802714036626288400346466238875820722185019422036099382765574971349;
    uint256 constant PUB_5_Y_HI = 15662407155244561138722520014552481953;
    uint256 constant PUB_5_Y_LO = 66707742778647595218111928322234010707041935021268588589253510456379936427575;
    uint256 constant PUB_6_X_HI = 33823168183990732088021214519137877293;
    uint256 constant PUB_6_X_LO = 30915246609043527501004547201348601377067661605622810673544834219172136146234;
    uint256 constant PUB_6_Y_HI = 10920851089083187094547368694523333539;
    uint256 constant PUB_6_Y_LO = 20545530051496472803651976950386914914393350104707712478883657480592716071282;
    uint256 constant PUB_7_X_HI = 19042913171001869559110165672421712161;
    uint256 constant PUB_7_X_LO = 89371818372594984091881096137556169926608933426929836416160353232289410580099;
    uint256 constant PUB_7_Y_HI = 22235027941304244883980876386960817062;
    uint256 constant PUB_7_Y_LO = 56544181220713280015945668869007809241435723973228764468574195480047812289968;
    uint256 constant PUB_8_X_HI = 21614546894761049849288815219819150964;
    uint256 constant PUB_8_X_LO = 54987000038392752483233193443571203960138842969922189814282453160585636856208;
    uint256 constant PUB_8_Y_HI = 9205230090433756963015488917297336207;
    uint256 constant PUB_8_Y_LO = 36362924991578181883196589467156636387311599414209953975478851305601811432208;
    uint256 constant PUB_9_X_HI = 29865334930888340129311902471637513634;
    uint256 constant PUB_9_X_LO = 10040890952804936443483991964890829514756347055802645115536591076620029875550;
    uint256 constant PUB_9_Y_HI = 18759347617923626438003645675439812012;
    uint256 constant PUB_9_Y_LO = 1700099211277660979486295396502205016817767636526097117681033343960910496774;
    uint256 constant PUB_10_X_HI = 33953373697630187843522733011137326639;
    uint256 constant PUB_10_X_LO = 74024509643699431515929257042367106600493984453077531973911280840707996946835;
    uint256 constant PUB_10_Y_HI = 4042499442336411307512150952785671564;
    uint256 constant PUB_10_Y_LO = 40006081677136432711385596649300618416774914335220172663689951220479592232182;
    uint256 constant PUB_11_X_HI = 29734343611613435475501677350982827523;
    uint256 constant PUB_11_X_LO = 74398033166865294420019499786016231605268173401007304437183733990825117478366;
    uint256 constant PUB_11_Y_HI = 33603671261129766074124369745237590459;
    uint256 constant PUB_11_Y_LO = 73451782796554790160493505796689699063703596998538161988279281457576792788305;
    uint256 constant PUB_12_X_HI = 2979133561800196370668957314173242534;
    uint256 constant PUB_12_X_LO = 101919915486621072884214368016442587622730659613819538752796346893584985758056;
    uint256 constant PUB_12_Y_HI = 6046673726743271439616647906203549128;
    uint256 constant PUB_12_Y_LO = 22210816149171757257018585659244327659669315662618095162903456619076248695910;
    uint256 constant PUB_13_X_HI = 30212815215492310475723259847498598314;
    uint256 constant PUB_13_X_LO = 50140483820324140404443667448955647865610766063341970861288904834285891874293;
    uint256 constant PUB_13_Y_HI = 26586580729982040061552925253149364481;
    uint256 constant PUB_13_Y_LO = 40822855166683094114592092922215346479059082212540132332903127243678985912843;
    uint256 constant PUB_14_X_HI = 27804284330881542592601054012704129508;
    uint256 constant PUB_14_X_LO = 57506015779691339888598368827269567026368323469507334280292194926293645102920;
    uint256 constant PUB_14_Y_HI = 6686307345307092921041220164671821590;
    uint256 constant PUB_14_Y_LO = 19550810779817240385053899518194596291355541684269413491573450492906473322386;
    uint256 constant PUB_15_X_HI = 20850151327237093427099534512494855879;
    uint256 constant PUB_15_X_LO = 60424410114303475378378295770859581999499032735204582381407806850052015018324;
    uint256 constant PUB_15_Y_HI = 20853943796439952119104432221329517920;
    uint256 constant PUB_15_Y_LO = 52453673051892167641286785724237832281194329325115839370920747383316532518182;
    uint256 constant PUB_16_X_HI = 25225834235010140281752412538068873402;
    uint256 constant PUB_16_X_LO = 43768746776409283489267446287945753586404541098838386536592751796585912423395;
    uint256 constant PUB_16_Y_HI = 26086150156876697304376150880147542518;
    uint256 constant PUB_16_Y_LO = 99178393439955643227680173011137227937234808160360202085726359796769664872750;
    uint256 constant PUB_17_X_HI = 32696744768943250071348132869543661312;
    uint256 constant PUB_17_X_LO = 86842225000250588900009287563169364569543909086465650885898685253074020622773;
    uint256 constant PUB_17_Y_HI = 16094400300304481920938029267316471897;
    uint256 constant PUB_17_Y_LO = 69178245743459164606002112185997752700083899648164045672219735368875930441585;

    /// Compute the public input linear combination.
    /// @notice Uses BLS12-381 G1 MSM precompile (EIP-2537) for efficient computation.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @param publicCommitments public inputs generated from pedersen commitments.
    /// @param commitments The Pedersen commitments from the proof (padded to 128 bytes each).
    /// @return x_hi The high part of the X coordinate of the resulting G1 point.
    /// @return x_lo The low part of the X coordinate.
    /// @return y_hi The high part of the Y coordinate.
    /// @return y_lo The low part of the Y coordinate.
    function publicInputMSM(
        uint256[17] calldata input,
        uint256[1] memory publicCommitments,
        uint256[4] memory commitments
    )
    internal view returns (uint256 x_hi, uint256 x_lo, uint256 y_hi, uint256 y_lo) {
        // The addition buffer holds the fixed point followed by the result of the MSM.
        bool success = true;
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            let terms := add(f, 0x80)
            let s
            // Element 0: PUB_0
            mstore(add(terms, 0x0), PUB_0_X_HI)
            mstore(add(terms, 0x20), PUB_0_X_LO)
            mstore(add(terms, 0x40), PUB_0_Y_HI)
            mstore(add(terms, 0x60), PUB_0_Y_LO)
            s := calldataload(input)
            mstore(add(terms, 0x80), s)
            success := and(success, lt(s, R))
            // Element 1: PUB_1
            mstore(add(terms, 0xa0), PUB_1_X_HI)
            mstore(add(terms, 0xc0), PUB_1_X_LO)
            mstore(add(terms, 0xe0), PUB_1_Y_HI)
            mstore(add(terms, 0x100), PUB_1_Y_LO)
            s := calldataload(add(input, 0x20))
            mstore(add(terms, 0x120), s)
            success := and(success, lt(s, R))
            // Element 2: PUB_2
            mstore(add(terms, 0x140), PUB_2_X_HI)
            mstore(add(terms, 0x160), PUB_2_X_LO)
            mstore(add(terms, 0x180), PUB_2_Y_HI)
            mstore(add(terms, 0x1a0), PUB_2_Y_LO)
            s := calldataload(add(input, 0x40))
            mstore(add(terms, 0x1c0), s)
            success := and(success, lt(s, R))
            // Element 3: PUB_3
            mstore(add(terms, 0x1e0), PUB_3_X_HI)
            mstore(add(terms, 0x200), PUB_3_X_LO)
            mstore(add(terms, 0x220), PUB_3_Y_HI)
            mstore(add(terms, 0x240), PUB_3_Y_LO)
            s := calldataload(add(input, 0x60))
            mstore(add(terms, 0x260), s)
            success := and(success, lt(s, R))
            // Element 4: PUB_4
            mstore(add(terms, 0x280), PUB_4_X_HI)
            mstore(add(terms, 0x2a0), PUB_4_X_LO)
            mstore(add(terms, 0x2c0), PUB_4_Y_HI)
            mstore(add(terms, 0x2e0), PUB_4_Y_LO)
            s := calldataload(add(input, 0x80))
            mstore(add(terms, 0x300), s)
            success := and(success, lt(s, R))
            // Element 5: PUB_5
            mstore(add(terms, 0x320), PUB_5_X_HI)
            mstore(add(terms, 0x340), PUB_5_X_LO)
            mstore(add(terms, 0x360), PUB_5_Y_HI)
            mstore(add(terms, 0x380), PUB_5_Y_LO)
            s := calldataload(add(input, 0xa0))
            mstore(add(terms, 0x3a0), s)
            success := and(success, lt(s, R))
            // Element 6: PUB_6
            mstore(add(terms, 0x3c0), PUB_6_X_HI)
            mstore(add(terms, 0x3e0), PUB_6_X_LO)
            mstore(add(terms, 0x400), PUB_6_Y_HI)
            mstore(add(terms, 0x420), PUB_6_Y_LO)
            s := calldataload(add(input, 0xc0))
            mstore(add(terms, 0x440), s)
            success := and(success, lt(s, R))
            // Element 7: PUB_7
            mstore(add(terms, 0x460), PUB_7_X_HI)
            mstore(add(terms, 0x480), PUB_7_X_LO)
            mstore(add(terms, 0x4a0), PUB_7_Y_HI)
            mstore(add(terms, 0x4c0), PUB_7_Y_LO)
            s := calldataload(add(input, 0xe0))
            mstore(add(terms, 0x4e0), s)
            success := and(success, lt(s, R))
            // Element 8: PUB_8
            mstore(add(terms, 0x500), PUB_8_X_HI)
            mstore(add(terms, 0x520), PUB_8_X_LO)
            mstore(add(terms, 0x540), PUB_8_Y_HI)
            mstore(add(terms, 0x560), PUB_8_Y_LO)
            s := calldataload(add(input, 0x100))
            mstore(add(terms, 0x580), s)
            success := and(success, lt(s, R))
            // Element 9: PUB_9
            mstore(add(terms, 0x5a0), PUB_9_X_HI)
            mstore(add(terms, 0x5c0), PUB_9_X_LO)
            mstore(add(terms, 0x5e0), PUB_9_Y_HI)
            mstore(add(terms, 0x600), PUB_9_Y_LO)
            s := calldataload(add(input, 0x120))
            mstore(add(terms, 0x620), s)
            success := and(success, lt(s, R))
            // Element 10: PUB_10
            mstore(add(terms, 0x640), PUB_10_X_HI)
            mstore(add(terms, 0x660), PUB_10_X_LO)
            mstore(add(terms, 0x680), PUB_10_Y_HI)
            mstore(add(terms, 0x6a0), PUB_10_Y_LO)
            s := calldataload(add(input, 0x140))
            mstore(add(terms, 0x6c0), s)
            success := and(success, lt(s, R))
            // Element 11: PUB_11
            mstore(add(terms, 0x6e0), PUB_11_X_HI)
            mstore(add(terms, 0x700), PUB_11_X_LO)
            mstore(add(terms, 0x720), PUB_11_Y_HI)
            mstore(add(terms, 0x740), PUB_11_Y_LO)
            s := calldataload(add(input, 0x160))
            mstore(add(terms, 0x760), s)
            success := and(success, lt(s, R))
            // Element 12: PUB_12
            mstore(add(terms, 0x780), PUB_12_X_HI)
            mstore(add(terms, 0x7a0), PUB_12_X_LO)
            mstore(add(terms, 0x7c0), PUB_12_Y_HI)
            mstore(add(terms, 0x7e0), PUB_12_Y_LO)
            s := calldataload(add(input, 0x180))
            mstore(add(terms, 0x800), s)
            success := and(success, lt(s, R))
            // Element 13: PUB_13
            mstore(add(terms, 0x820), PUB_13_X_HI)
            mstore(add(terms, 0x840), PUB_13_X_LO)
            mstore(add(terms, 0x860), PUB_13_Y_HI)
            mstore(add(terms, 0x880), PUB_13_Y_LO)
            s := calldataload(add(input, 0x1a0))
            mstore(add(terms, 0x8a0), s)
            success := and(success, lt(s, R))
            // Element 14: PUB_14
            mstore(add(terms, 0x8c0), PUB_14_X_HI)
            mstore(add(terms, 0x8e0), PUB_14_X_LO)
            mstore(add(terms, 0x900), PUB_14_Y_HI)
            mstore(add(terms, 0x920), PUB_14_Y_LO)
            s := calldataload(add(input, 0x1c0))
            mstore(add(terms, 0x940), s)
            success := and(success, lt(s, R))
            // Element 15: PUB_15
            mstore(add(terms, 0x960), PUB_15_X_HI)
            mstore(add(terms, 0x980), PUB_15_X_LO)
            mstore(add(terms, 0x9a0), PUB_15_Y_HI)
            mstore(add(terms, 0x9c0), PUB_15_Y_LO)
            s := calldataload(add(input, 0x1e0))
            mstore(add(terms, 0x9e0), s)
            success := and(success, lt(s, R))
            // Element 16: PUB_16
            mstore(add(terms, 0xa00), PUB_16_X_HI)
            mstore(add(terms, 0xa20), PUB_16_X_LO)
            mstore(add(terms, 0xa40), PUB_16_Y_HI)
            mstore(add(terms, 0xa60), PUB_16_Y_LO)
            s := calldataload(add(input, 0x200))
            mstore(add(terms, 0xa80), s)
            success := and(success, lt(s, R))
            // Element 17: PUB_17
            mstore(add(terms, 0xaa0), PUB_17_X_HI)
            mstore(add(terms, 0xac0), PUB_17_X_LO)
            mstore(add(terms, 0xae0), PUB_17_Y_HI)
            mstore(add(terms, 0xb00), PUB_17_Y_LO)
            s := mload(publicCommitments)
            mstore(add(terms, 0xb20), s)
            success := and(success, lt(s, R))

            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1MSM, terms, 0xb40, terms, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            // verifyProof has already subgroup-checked this commitment in the Pedersen pairing.
            mcopy(add(f, 0x80), commitments, 0x80)
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))

            x_hi := mload(f)
            x_lo := mload(add(f, 0x20))
            y_hi := mload(add(f, 0x40))
            y_lo := mload(add(f, 0x60))
        }
        if (!success) {
            // Either Public input not in field, or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert PublicInputNotInField();
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @notice There is no return value. If the function does not revert, the
    /// proof was successfully verified.
    /// @param proof the serialized proof, containing Ar (96 bytes G1), Bs (192 bytes G2),
    /// Krs (96 bytes G1) = 384 bytes total.
    /// Followed by commitments (1 × 96 bytes G1) and commitmentPok (96 bytes G1).
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        bytes calldata proof,
        uint256[17] calldata input
    ) public view {
        require(proof.length == 576, "invalid proof length");
        // Load commitment points and compute public commitment hashes
        uint256[1] memory publicCommitments;
        uint256[4] memory commitments;

        // Load commitment points from proof (padded to 128 bytes each in memory).
        // Translate canonical gnark infinity (0x40 || 0^95) to EIP-2537 all-zeros
        // and reject unflagged all-zeros, while leaving raw calldata untouched for hashing.
        bool commitmentValid = true;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            // Commitment 0: decode canonical 96-byte G1 from calldata into 128-byte EIP-2537 slot
            commitmentValid := and(commitmentValid, decodeG1(add(commitments, 0x0), add(proof.offset, 0x180)))
        }
        if (!commitmentValid) {
            revert CommitmentInvalid();
        }

        // Compute public commitment hashes
        uint256[] memory publicAndCommitmentCommitted;

        // Hash: keccak256(commitment_raw_bytes || publicAndCommitmentCommitted) % R
        // The commitment raw bytes are 96 bytes from calldata
        {
            bytes memory hashInput = abi.encodePacked(
                proof[384:480],
                publicAndCommitmentCommitted
            );
            publicCommitments[0] = uint256(keccak256(hashInput)) % R;
        }

        // Verify Pedersen commitments
        bool success;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }

            let f := mload(0x40)

            // Pair 0: e(commitment, GSigmaNeg)
            // Load commitment G1 point (already padded in commitments memory)
            mcopy(f, commitments, 0x80)
            // GSigmaNeg G2 point
            mstore(add(f, 0x80), PEDERSEN_GSIGMANEG_X_0_HI)
            mstore(add(f, 0xa0), PEDERSEN_GSIGMANEG_X_0_LO)
            mstore(add(f, 0xc0), PEDERSEN_GSIGMANEG_X_1_HI)
            mstore(add(f, 0xe0), PEDERSEN_GSIGMANEG_X_1_LO)
            mstore(add(f, 0x100), PEDERSEN_GSIGMANEG_Y_0_HI)
            mstore(add(f, 0x120), PEDERSEN_GSIGMANEG_Y_0_LO)
            mstore(add(f, 0x140), PEDERSEN_GSIGMANEG_Y_1_HI)
            mstore(add(f, 0x160), PEDERSEN_GSIGMANEG_Y_1_LO)

            // Pair 1: e(Pok, G)
            // Decode canonical 96-byte PoK from proof calldata (at offset after commitments)
            success := decodeG1(add(f, 0x180), add(proof.offset, 0x1e0))
            // G point
            mstore(add(f, 0x200), PEDERSEN_G_X_0_HI)
            mstore(add(f, 0x220), PEDERSEN_G_X_0_LO)
            mstore(add(f, 0x240), PEDERSEN_G_X_1_HI)
            mstore(add(f, 0x260), PEDERSEN_G_X_1_LO)
            mstore(add(f, 0x280), PEDERSEN_G_Y_0_HI)
            mstore(add(f, 0x2a0), PEDERSEN_G_Y_0_LO)
            mstore(add(f, 0x2c0), PEDERSEN_G_Y_1_HI)
            mstore(add(f, 0x2e0), PEDERSEN_G_Y_1_LO)

            // BLS12_PAIR: 2 pairs × 384 bytes = 768 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x300, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            revert CommitmentInvalid();
        }

        (uint256 Lx_hi, uint256 Lx_lo, uint256 Ly_hi, uint256 Ly_lo) = publicInputMSM(
            input,
            publicCommitments,
            commitments
        );

        // Verify the Groth16 pairing equation:
        // e(A, B) · e(C, -δ) · e(α, -β) · e(L_pub, -γ) = 1
        //
        // Pairing input: 4 pairs × (G1[128] + G2[256]) = 4 × 384 = 1536 bytes
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            function decodeG2(dst, src) -> ok {
                // gnark-crypto serializes G2 as (X.A1, X.A0, Y.A1, Y.A0);
                // EIP-2537 expects (X.A0, X.A1, Y.A0, Y.A1). Check canonical
                // infinity (0x40 || 0^191) and reject unflagged all-zeros before reordering.
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let w3 := calldataload(add(src, 0x60))
                let w4 := calldataload(add(src, 0x80))
                let w5 := calldataload(add(src, 0xa0))
                let rest := or(or(w1, w2), or(w3, or(w4, w5)))
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                // X.A0
                mstore(dst, shr(128, shl(128, w1)))
                mstore(add(dst, 0x20), w2)
                // X.A1
                mstore(add(dst, 0x40), shr(128, w0))
                mstore(add(dst, 0x60), or(shl(128, w0), shr(128, w1)))
                // Y.A0
                mstore(add(dst, 0x80), shr(128, shl(128, w4)))
                mstore(add(dst, 0xa0), w5)
                // Y.A1
                mstore(add(dst, 0xc0), shr(128, w3))
                mstore(add(dst, 0xe0), or(shl(128, w3), shr(128, w4)))
            }

            let f := mload(0x40)

            // Pair 0: e(A, B)
            // A (G1): 96 bytes at proof offset 0x00
            success := decodeG1(f, proof.offset)
            // B (G2): 192 bytes at proof offset 0x60
            success := and(success, decodeG2(add(f, 0x80), add(proof.offset, 0x60)))

            // Pair 1: e(C, -δ)
            // C (G1): 96 bytes at proof offset 0x120
            success := and(success, decodeG1(add(f, 0x180), add(proof.offset, 0x120)))
            // -δ (constant G2)
            mstore(add(f, 0x200), DELTA_NEG_X_0_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_0_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_1_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_1_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_0_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_0_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_1_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_1_LO)

            // Pair 2: e(α, -β)
            mstore(add(f, 0x300), ALPHA_X_HI)
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)
            mstore(add(f, 0x380), BETA_NEG_X_0_HI)
            mstore(add(f, 0x3a0), BETA_NEG_X_0_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_1_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_1_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_0_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_0_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_1_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_1_LO)

            // Pair 3: e(L_pub, -γ)
            mstore(add(f, 0x480), Lx_hi)
            mstore(add(f, 0x4a0), Lx_lo)
            mstore(add(f, 0x4c0), Ly_hi)
            mstore(add(f, 0x4e0), Ly_lo)
            mstore(add(f, 0x500), GAMMA_NEG_X_0_HI)
            mstore(add(f, 0x520), GAMMA_NEG_X_0_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_1_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_1_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_0_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_0_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_1_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_1_LO)

            // BLS12_PAIR: 4 pairs × 384 bytes = 1536 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x600, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}
