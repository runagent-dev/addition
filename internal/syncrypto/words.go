package syncrypto

// wordList has 256 short, distinct, easily spoken words: one per byte.
var wordList = [256]string{
	"acorn", "adobe", "agent", "alarm", "album", "alley", "amber", "anchor", "angle", "apple", "apron", "arena", "arrow", "aspen", "atlas", "attic",
	"badge", "bagel", "baker", "bamboo", "banjo", "barley", "basin", "beach", "beacon", "berry", "bison", "blade", "blanket", "blossom", "bonnet", "border",
	"bottle", "bramble", "bridge", "brook", "bucket", "bugle", "butter", "cabin", "cactus", "camel", "candle", "canoe", "canyon", "carpet", "castle", "cedar",
	"chalk", "cherry", "chess", "cinder", "circus", "citrus", "clover", "cobalt", "comet", "copper", "coral", "cotton", "cradle", "crater", "cricket", "crystal",
	"daisy", "dancer", "delta", "desert", "dingo", "dolphin", "domino", "dragon", "drift", "drum", "eagle", "easel", "echo", "eclipse", "elbow", "ember",
	"emerald", "engine", "falcon", "fable", "feather", "fender", "fern", "ferry", "fiddle", "fig", "flame", "flint", "forest", "fossil", "fox", "frost",
	"gable", "galaxy", "garden", "garnet", "gazelle", "geyser", "ginger", "glacier", "globe", "goblet", "granite", "grape", "gravel", "guitar", "hammock", "harbor",
	"harvest", "hazel", "helmet", "heron", "hickory", "honey", "horizon", "hornet", "husky", "igloo", "indigo", "iris", "island", "ivory", "jacket", "jaguar",
	"jasmine", "jelly", "jewel", "jigsaw", "juniper", "kayak", "kernel", "kettle", "kiwi", "koala", "ladder", "lagoon", "lantern", "laurel", "lemon", "lentil",
	"lilac", "linen", "lizard", "llama", "lobster", "locket", "lotus", "lumber", "magnet", "mango", "maple", "marble", "meadow", "melon", "mesa", "meteor",
	"mint", "mirror", "mitten", "monsoon", "mosaic", "muffin", "nectar", "needle", "nickel", "nutmeg", "oasis", "ocean", "olive", "onyx", "opal", "orbit",
	"orchid", "otter", "oyster", "paddle", "pagoda", "panda", "papaya", "parrot", "pebble", "pepper", "piano", "pigeon", "pillow", "pine", "planet", "plum",
	"pocket", "polka", "poppy", "prairie", "pretzel", "puffin", "pumpkin", "quartz", "quill", "quilt", "rabbit", "radar", "raven", "reef", "ribbon", "river",
	"robin", "rocket", "saddle", "saffron", "salmon", "sandal", "sapphire", "satin", "scarf", "shadow", "shell", "sierra", "silver", "sketch", "sparrow", "spruce",
	"squash", "statue", "summit", "sunset", "swan", "tablet", "tango", "teapot", "thistle", "thunder", "tiger", "timber", "toffee", "topaz", "tulip", "tundra",
	"turtle", "umbrella", "valley", "velvet", "violet", "walnut", "walrus", "willow", "window", "winter", "wizard", "yarrow", "yogurt", "zebra", "zenith", "zephyr",
}
