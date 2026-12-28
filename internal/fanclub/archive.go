// Package fanclub implements The Just-Inn message board. The public
// conversations are fiction. A visitor's additions stay in their own copy.
package fanclub

type message struct {
	Name, Text, Sig, Date string
}

type thread struct {
	ID, Room, Title string
	Messages        []message
}

var rooms = []string{"On tour", "TV & radio", "Photo swaps", "Magazines & posters", "Room 131"}

// Each member has a consistent screen name, location and signature.
type member struct{ Name, Town, Sig string }

var members = []member{
	{"LindsJT", "Orlando, FL", "~*~ Lindsey ~*~ Inn Keeper ~*~ sign my guestbook!!"},
	{"MemphisMel", "Memphis, TN", "luv, mel :o) * 3 shows & counting!!"},
	{"JRT4ever", "Cleveland, OH", "section 204 • row H • seat 11"},
	{"BlueShades", "Buffalo, NY", "uh oh!! ICQ ate my list AGAIN :("},
	{"cassettekid", "Chicago, IL", "Trading VHS in SP only, please."},
	{"TearinUpTara", "Tampa, FL", "Tara + Jen • road trip '99"},
	{"angieNYC", "Queens, NY", "* aNgIe * look 4 me on TRL!!"},
	{"starryeyed", "Boston, MA", "* * * make a wish * * *"},
	{"BballBri", "Nashville, TN", "JT in a basketball jersey = my desktop"},
	{"justinsgirl83", "Dayton, OH", "~* aShLeY *~ future Mrs. Timberlake (duh!!)"},
	{"MissDiscman", "Toronto, ON", "Canadian Justin fans, where are you??"},
	{"KTfromNJ", "Newark, NJ", "I have the blue Sharpie. Ask me why."},
	{"SunnyD", "Tucson, AZ", "denise • keeper of the yellow vest"},
	{"OrlandoAmy", "Orlando, FL", "I still have my MMC tapes."},
	{"Megz99", "Detroit, MI", "~*MeGz*~ if Y2K eats my puter tell Justin i luv him"},
	{"FilmGirl", "Portland, OR", "Double prints. No scans without credit!"},
	{"pocketJT", "Raleigh, NC", "JT lives in the front of my Trapper Keeper"},
	{"TrishOnTour", "Pittsburgh, PA", "bus 2, back seat, window side"},
	{"JessDialUp", "Austin, TX", "brb my sister needs the phone AGAIN"},
	{"KimmyUK", "Leeds, UK", "PAL tapes only xx"},
	{"sneakerfan", "Milwaukee, WI", "Just here to settle the shoe debate."},
	{"BeckyB", "Cincinnati, OH", "i got a scanner!!! send me ur pix!!"},
	{"JTsMixtape", "Atlanta, GA", "side A for the car, side B for the bus"},
	{"Alicia79", "Denver, CO", "alt.music • concert reviews"},
	{"SilverInk", "Baltimore, MD", "PLEASE don't fold the photos"},
	{"nikkisroom", "Phoenix, AZ", "i have 73 pix of Justin up. 74 if u shut the door."},
	{"elle_81", "St Louis, MO", "Elle | fan book coordinator"},
	{"FrontRowFran", "Seattle, WA", "ok so it was row W"},
	{"JennFromVA", "Richmond, VA", "Jenn <3 Justin 4-ever & a day"},
	{"vcrqueen", "San Diego, CA", "Set your VCR five minutes early!!"},
	{"Lane7", "Charlotte, NC", "Jen's very patient older sister"},
	{"natstar", "London, UK", "Nat • mailing list digest please"},
}

func m(n int, day, text string) message {
	u := members[n]
	return message{u.Name, text, u.Sig, "Nov " + day + ", 1999"}
}

var archive = []thread{
	{"superteen", "Magazines & posters", "NEVER go halfs on SuperTeen w/ ur sister!!!", []message{
		m(25, "19", "ok we get ONE SuperTeen. i get the *NSYNC poster n she gets the BSB one. fine. so we get home, take the staples out reeeeal careful...\n\nITS THE SAME POSTER!!!!!!!!"),
		m(9, "19", "omg is it the HUGE one?? mines 15 by 21. i priced a frame n my mom goes for that much $$ justin better come over here & hang it himself.\n\nummm OKAY MOM :o)"),
		m(25, "19", "yea :*( she gets nick til sunday cuz she paid the tax. i can see justin if i go outside n look in our bedroom window"),
		m(16, "20", "nikki!! fishing line + 2 clothespins. hang it from the ceiling between ur beds. we did that at camp!!"),
		m(25, "20", "k we did it. when the heat kicks on i get justin every 8 seconds or so")}},
	{"j14", "Magazines & posters", "did ne1 else buy the Oct. J-14 TWICE or am i a dork??", []message{
		m(14, "19", "i bought it cuz *NSYNC was on the cover & Justin looked sooooo fine. then i wanted the posters out AND i wanted to cut out the fingertip fortune teller but i didnt wanna wreck my J-14.\n\nso there went the rest of my babysitting $$ lol"),
		m(21, "19", "MEG!!! i could of xeroxed it 4 u!! my mom lets me use the machine at her work on sat."),
		m(14, "20", "umm where were u LAST month?? hehe j/k. i made my own in study hall. pick a color then a # & lift it up to see who ur gonna marry. i sent it to linds!!"),
		m(3, "20", "I played it at Meg's. Got Justin. Picked a diff. color AND a diff. number. Got Justin.\n\nMeg I unfolded it.")}},
	{"trade", "Magazines & posters", "WANTED July '98 Teen Machine poster!! will trade May '98 BB", []message{
		m(24, "18", "Does anybody still have last summer's Teen Machine w/ the *NSYNC poster? I used mine to cover my math book in Sept. Justin's face is right on the spine and we have math EVERY DAY."),
		m(12, "19", "the july one w/ like half a pg on them?? got it!! which BB pinup do u have?"),
		m(24, "19", "May '98, pages 60 and 61. Same pic as the For the Girl Who Has Everything single. Got an extra for my cousin & then she decided she liked Hanson."),
		m(12, "20", "kewl!! i'll put mine btwn 2 pcs of cardboard. PLEASE dont take justin to algebra again lol")}},
	{"wakeup", "Room 131", "Linds!!! about the wake up calls...", []message{
		m(18, "19", "if its justin doing the wake up calls can u put me down for 6:45 tomorrow??"),
		m(0, "19", "Jess its a wav of Justin saying hi. U have to set it up on ur OWN computer. I sent it to u twice!!"),
		m(18, "19", "i did!! it says windows has to restart. hang on"),
		m(18, "20", "omg i made it the windows START UP sound by accident\n\nmy dad was up doing the checkbook at like 1 am & justin goes HI WHATS UP"),
		m(0, "20", "LOL did he get mad??"),
		m(18, "20", "no he said hi back")}},
	{"starlake", "On tour", "Star Lake July 11... did NEbody get a pic of our sign??", []message{
		m(17, "18", "Pgh ppl!! Sun nite at Star Lake, right in front on the lawn. Our sign said JUSTIN CALL ME & my mom made me take the # off in the parking lot. I need a pic for his bday book!!"),
		m(2, "19", "Was yours the one w/ the little cardboard phone on it? I have the BACK of it in like 6 pix."),
		m(17, "20", "YES!!!! omg can i have one?? the back is my little brothers science fair project & he has to turn it in again")}},
	{"encore", "On tour", "who saw Justin give that lil girl his towel???", []message{
		m(1, "19", "y'all i FINALLY got my doubles back from this summer!! during the encore Justin walked right out to the end of the ramp & got down on one knee & handed his towel to this lil girl on her daddy's shoulders. i got the WHOLE thing cept for 1 arm. was that ne1 here??"),
		m(17, "19", "OUR SECTION!!! her dad held it up like he caught a home run. even my aunt was bawling & the whole ride there shes like im only going so u girls have a ride"),
		m(2, "19", "Mel was that when Justin pointed up at the balcony?? Beth SWEARS he was pointing at our sign. It took us 2 whole days to glue those stupid sequins on."),
		m(27, "20", "I could read it from the other side of the arena. I think the guy flying our plane could read it too. :P"),
		m(1, "20", "YESSS the silver letters!! i'll scan it after supper if dad remebers to bring the cord home from work")}},
	{"line", "On tour", "floor or 1st row on the side?? plzzz answer b4 10!!", []message{
		m(9, "19", "mom said if tix go on sale while im in school she'll go 4 me. she made me draw the stage & put an X where justin stands. he starts on the left rite??"),
		m(5, "19", "YOUR left, not his!! row 14 on the floor i saw Justin thru the space between 2 girls in matching bucket hats :("),
		m(30, "20", "First row on the side. We could see Justin counting everybody in before the lights came up. Even my sister shut up for that part."),
		m(9, "20", "k i just called my mom at work to move the X & she put me on hold")}},
	{"trl", "TV & radio", "TRL roll call!! who's votin monday??", []message{
		m(6, "18", "carson read the sign NEXT to mine thurs!! on my tape u see half my J then they cut to justin cracking up. did ne1 get it w/o the bottom cut off??"),
		m(11, "19", "I taped it. Silver marker?? I hit pause & made my brother come in and read it."),
		m(6, "19", "yep!! the silver sharpie died on the S thats why the rest is blue"),
		m(0, "20", "Mon. rite after school!! I'll put the results on the front pg b4 dinner. Dont forget to vote 4 the Dec. Justin pic here too!!")}},
	{"tapes", "TV & radio", "Disney special tape tree (round 3) READ THIS FIRST", []message{
		m(4, "17", "I can dub 4 more copies of the concert special. Mine starts at the Disney logo & goes thru the credits. If you got one last round please take at least one person this time. SP only, ok?"),
		m(13, "18", "I can take two. Right in the middle of Justin's closeup on my old tape there's a minute of my dad's fishing show. I'll use yours as the master."),
		m(19, "18", "can anyone do PAL please?? sent a blank over last time and all i got back was snow :("),
		m(31, "19", "Kimmy!! mum's got a multi system video now. I'll do yours straight after mine xx")}},
	{"bus", "On tour", "got my pix back. 23 pictures of the same hand.", []message{
		m(3, "17", "Pic #1 is the tour bus. #2 thru #24 are the hand of the girl in front of me. She had a really nice french manicure."),
		m(15, "18", "Hold the negatives up to a light!! Sometimes the lab cuts off the edges. You might get a better print."),
		m(3, "19", "UPDATE!! found the very top of Justin's head on one of the negatives.\n\nI'm getting an 8x10.")}},
	{"letter", "Room 131", "Justin's b-day book *PLS leave room for the holes*", []message{
		m(26, "16", "We're doing one page per state for Justin's 19th b-day. Write your concert memories on ONE side only & leave an inch on the left so I can punch holes. Dec 1st is the deadline!!"),
		m(14, "17", "is glitter still ok?? plz say yes cuz if its not i have a MAJOR problem"),
		m(26, "18", "Meg, put yours in a freezer bag. My mom's still vacuuming up stars from last yr.")}},
	{"jersey", "Room 131", "need a GOOD pic of J's b-ball jersey", []message{
		m(8, "15", "im trying to make one like Justin wore at soundcheck. do the #'s have silver around em or is it just the flash??"),
		m(20, "17", "Silver. Shoes are white w/ a blue stripe too. My sister taped the blowup to the ceiling above our bunk beds. I get a lot of time to study it.")}},
	{"phone", "TV & radio", "radio interview this a.m. HELP!!", []message{
		m(18, "16", "what did justin say at the very end?? my bus came & mom shut the radio off rite in the middle of a sentance"),
		m(22, "16", "something about taking his own cereal on the road. i got it on tape but u can hear me telling my little brother to shut up like 14 times")}},
	{"canada", "On tour", "Toronto peeps!! meet by the t-shirt stand next time?", []message{
		m(10, "15", "Next show lets all wear baby blue ribbons so we can actually find each other. Last time I asked 12 girls if they were from the Inn."),
		m(7, "15", "i was #7!! and #9 lol u asked me twice")}},
	{"wall", "Photo swaps", "how do u get tape off w/o taking the paint off too??", []message{
		m(25, "14", "running outta room on the back of my door. the big justin poster fell on me last nite & i about DIED i thought somebody was in my room"),
		m(16, "15", "Stick the tape on a piece of paper first. And dont put him right over the heating vent!! Mine waves at me.")}},
	{"photos", "Photo swaps", "NEW SCANS!! Justin signing autographs after soundcheck", []message{
		m(21, "14", "i got the scanner to work!!! theres 3 of justin in the lil blue sunglasses. last ones sideways just tilt ur head lol i dunno how to fix it yet"),
		m(23, "15", "I turned the monitor. Dad says please fix it.")}},
	{"first", "Room 131", "~*~ The Just-Inn Guestbook ~*~ check in here!!", []message{
		m(0, "12", "Hiyee!! I'm Lindsey, ur Inn Keeper :o) My friends made me quit bringing my Justin pics to lunch so now u guys get to see em ALL lol. Sign in & tell us when u first fell for J!!\n\nP.S. Room 131 cuz his b-day is 1/31. I have NO clue what hotel he's at. Plz quit IMing me about that!!"),
		m(28, "13", "Jenn here!! i went to the mall to get my cousin a b-day present & came home w/ a Justin calendar. her b-day was in March."),
		m(29, "14", "Disney special!! I rewind the part where Justin talks to the audience so much my VCR makes a different noise when it gets there.")}},
}

func regularReply(id, room string) message {
	switch id {
	case "first":
		return m(0, "20", "Welcome to the Inn!! :o) I put a mint on ur pillow. It's a Certs. My mom wouldn't let me open the good candy.")
	case "wakeup":
		return m(18, "20", "update... dad took justin off the puter.\n\nhe put him on the one at WORK")
	case "superteen":
		return m(25, "20", "dad just stood here watching it spin for like 5 mins & asked if we could do this w/ the christmas cards")
	case "j14":
		return m(14, "20", "ok there was ONE flap that said JC. I glued it shut. so sue me :P")
	case "trade":
		return m(24, "20", "All ready! Wrote DO NOT BEND on it & Dad wants to know how I'm gonna get it in the mailbox.")
	case "starlake":
		return m(17, "20", "mom sez u can use the pic but i am NOT allowed to glue the # back on lol")
	case "encore":
		return m(1, "20", "dad remembered the cord!! that arm is my aunt's btw. i can see the bracelet i made her in camp :o)")
	case "line":
		return m(9, "20", "she got the tix!!! she brought the drawing home too. the lady taped it up at the counter so all the other moms could see where justin stands")
	case "trl":
		return m(11, "20", "Angie I went frame by frame. Got all of JUST and the dot on the i. That's my blue Sharpie btw. I want it back!!")
	case "tapes":
		return m(13, "20", "Anybody who got my FIRST dub, fast forward thru the bass fishing. Justin comes back.")
	case "bus":
		return m(3, "20", "The lady at the photo counter asked if I wanted the hand cropped out. I almost hugged her.")
	case "letter":
		return m(14, "20", "elle i put it in 2 baggies like u said. theres glitter in the 2nd bag. HOW??")
	case "jersey":
		return m(8, "20", "thanx!! got the silver paint. i just did the back & realized i didnt put anything inside the shirt :(")
	case "phone":
		return m(22, "20", "ok i played it again w/ headphones. make that 15 times.")
	case "canada":
		return m(10, "20", "Starry I am SO sorry!! Were you the one who said no the second time??")
	case "wall":
		return m(25, "20", "took the tape off. i gotta find a poster like 2 inches bigger b4 mom gets home")
	case "photos":
		return m(21, "20", "i fixed it!! ok now the other 2 are sideways")
	}

	switch room {
	case "On tour":
		return m(17, "20", "ne1 else get their doubles back yet?? the lady at the drugstore knew which concert i went to b4 i even told her lol")
	case "TV & radio":
		return m(4, "20", "Still taping. If anybody sees Justin pls post the time on the VCR counter. My little brother reset ours.")
	case "Magazines & posters":
		return m(21, "20", "ne1 need a copy 4 their binder?? moms letting me make 2 more b4 the toner runs out")
	case "Photo swaps":
		return m(15, "20", "Save the originals too!! I saved the little one over the big one & now Justin's the size of a postage stamp.")
	default:
		return m(0, "20", "Hey!! I added another pg to the b-day book. Leave me a msg b4 Dec 1st if u want in!! NO MORE LOOSE GLITTER (my mom made me type that)")
	}
}
