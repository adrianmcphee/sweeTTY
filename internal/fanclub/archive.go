// Package fanclub implements the Just Justin message board. The public
// conversations are fiction. A visitor's additions stay in their own copy.
package fanclub

type message struct {
	Name, Text, Sig, Date string
}

type thread struct {
	ID, Room, Title string
	Messages        []message
}

var rooms = []string{"On tour", "TV & radio", "Photo swaps", "Magazines & posters", "Just Justin"}

// Each member has a consistent screen name, location and signature.
type member struct{ Name, Town, Sig string }

var members = []member{
	{"LindsJT", "Orlando, FL", "* Lindsey * webmistress * please sign the guestbook!"},
	{"MemphisMel", "Memphis, TN", "mel ~ 3 shows and counting!"},
	{"JRT4ever", "Cleveland, OH", "section 204 • row H • seat 11"},
	{"BlueShades", "Buffalo, NY", "ICQ is broken again. Leave it here!"},
	{"cassettekid", "Chicago, IL", "Trading VHS in SP only, please."},
	{"TearinUpTara", "Tampa, FL", "Tara + Jen • road trip '99"},
	{"angieNYC", "Queens, NY", "I was outside the TRL window!"},
	{"starryeyed", "Boston, MA", "* * * make a wish * * *"},
	{"BballBri", "Nashville, TN", "JT in a basketball jersey = my desktop"},
	{"justinsgirl83", "Dayton, OH", "~* Ash *~ saving for front row"},
	{"MissDiscman", "Toronto, ON", "Canadian Justin fans, where are you??"},
	{"KTfromNJ", "Newark, NJ", "I have the blue Sharpie. Ask me why."},
	{"SunnyD", "Tucson, AZ", "denise • keeper of the yellow vest"},
	{"OrlandoAmy", "Orlando, FL", "I still have my MMC tapes."},
	{"Megz99", "Detroit, MI", "*megan* riding out Y2K with my discman"},
	{"FilmGirl", "Portland, OR", "Double prints. No scans without credit!"},
	{"pocketJT", "Raleigh, NC", "little picture in my clear binder"},
	{"TrishOnTour", "Pittsburgh, PA", "bus 2, back seat, window side"},
	{"JessDialUp", "Austin, TX", "brb my sister needs the phone"},
	{"KimmyUK", "Leeds, UK", "PAL tapes only xx"},
	{"sneakerfan", "Milwaukee, WI", "Just here to settle the shoe debate."},
	{"BeckyB", "Cincinnati, OH", "I finally got a scanner!!!"},
	{"JTsMixtape", "Atlanta, GA", "side A for the car, side B for the bus"},
	{"Alicia79", "Denver, CO", "alt.music • concert reviews"},
	{"SilverInk", "Baltimore, MD", "PLEASE don't fold the photos"},
	{"nikkisroom", "Phoenix, AZ", "All four walls. Yes, even the door."},
	{"elle_81", "St Louis, MO", "Elle | fan book coordinator"},
	{"FrontRowFran", "Seattle, WA", "the name is aspirational"},
	{"JennFromVA", "Richmond, VA", "One day I will meet Justin in a record store."},
	{"vcrqueen", "San Diego, CA", "Set your VCR five minutes early!!"},
	{"Lane7", "Charlotte, NC", "Jen's very patient older sister"},
	{"natstar", "London, UK", "Nat • mailing list digest please"},
}

func m(n int, day, text string) message {
	u := members[n]
	return message{u.Name, text, u.Sig, "Nov " + day + ", 1999"}
}

var archive = []thread{
	{"superteen", "Magazines & posters", "My sister and I went halves on SuperTeen. BIG mistake.", []message{
		m(25, "19", "We bought SuperTeen together and she said I could have the *NSYNC poster if she could have the Backstreet Boys one. Fine. We get home and unfold it. IT’S THE SAME POSTER."),
		m(9, "19", "oh noooo. Is it the big one?? I measured mine for a frame. 15 by 21. Mom said for that much money Justin better come over and hang it."),
		m(25, "19", "YES. She has Nick facing out till Sunday because she paid the tax. I can see Justin if I stand outside our bedroom window."),
		m(16, "20", "Take it off the window!! Two clothespins and fishing line from the ceiling. You each get a side of the room."),
		m(25, "20", "We tried it. When the heat comes on I get Justin about every 8 seconds.")}},
	{"j14", "Magazines & posters", "Did anybody else buy TWO copies of the October J-14?", []message{
		m(14, "19", "I bought it for Justin on the *NSYNC cover. Then I wanted to take the posters out AND cut out the fingertip fortune teller. So I went back with my babysitting money and bought the same magazine again."),
		m(21, "19", "Meg I could have copied the game for you!! My mom lets me use the machine at work on Saturdays."),
		m(14, "20", "Where were you last month??? Anyway I made my own for lunch. Pick a color, pick a number, lift the flap and it tells you which guy you’re going to marry."),
		m(3, "20", "I played this at her house. I got Justin. I picked a different number and got Justin. I unfolded the whole thing.")}},
	{"trade", "Magazines & posters", "WANTED July ’98 Teen Machine poster • I have May ’98 BB", []message{
		m(24, "18", "Does anybody still have last summer’s Teen Machine with the *NSYNC poster? I bought mine at the bus station and used it to cover my math book. Justin’s face is right on the spine and we have math EVERY DAY."),
		m(12, "19", "The July one with only half a page about them? I have it! Which BB pinup are you trading?"),
		m(24, "19", "May 1998. Look on pages 60 and 61. Same group picture as the For the Girl Who Has Everything single. I bought an extra copy for my cousin and then she decided she liked Hanson."),
		m(12, "20", "Deal! I’ll put mine between two pieces of cardboard. PLEASE don’t take Justin to algebra again.")}},
	{"starlake", "On tour", "Star Lake • July 11 • does anybody have a picture of our sign?", []message{
		m(17, "18", "Pittsburgh people! Sunday night at Star Lake, right near the front of the lawn. Our sign said JUSTIN CALL ME and my mom made me take the number off in the parking lot. I need a picture for the birthday book."),
		m(2, "19", "Was yours the one with the little cardboard telephone on it? I have the back of it in about six pictures."),
		m(17, "20", "YES!! Please send me one. The back is my little brother’s science fair project. He has to turn it in again.")}},
	{"encore", "On tour", "Who else saw Justin give the little girl his towel?", []message{
		m(1, "19", "I finally got my doubles back from the summer show. During the encore Justin walked right over to the end of the ramp, knelt down and handed his towel to this tiny girl on her dad’s shoulders. I got the WHOLE thing except for one arm in the way. Was that anybody here??"),
		m(17, "19", "That was our section!! The dad held it up like he’d caught a home run. Everyone behind us was crying including my aunt, who had spent the entire drive saying she was only there to park."),
		m(2, "19", "Mel, is that the part where Justin points up at the balcony? My friend swears he was pointing at our sign. It took us two days to glue those sequins on."),
		m(27, "20", "I was in the balcony and could read your sign from across the arena. Pretty sure the pilot of our plane could too."),
		m(1, "20", "YES the silver letters! I’ll put the scan up after dinner. Dad has to bring the cable home from work.")}},
	{"line", "On tour", "Floor seats or first row on the side? Help before 10am!", []message{
		m(9, "19", "Mom says if tickets go on sale while I’m at school she’ll go to the counter for me. She made me draw a picture of the stage and put an X where Justin stands. Does he still start on the left??"),
		m(5, "19", "YOUR left, not his left. We had row 14 on the floor and I spent half the night looking through the gap between two girls’ matching bucket hats."),
		m(30, "20", "First row on the side. We could see Justin counting everybody in before the lights came up. You miss that from the floor."),
		m(9, "20", "I just called Mom at work to change the X. She put me on hold.")}},
	{"trl", "TV & radio", "TRL roll call • who’s voting on Monday?", []message{
		m(6, "18", "Carson read the sign next to mine on Thursday!! On the tape you can see half my J and then the camera cuts to Justin laughing in the studio. Did somebody get it without the bottom cut off?"),
		m(11, "19", "I taped it. Is yours the one in silver marker? I paused it and made my brother come in and read it."),
		m(6, "19", "YES. The silver marker died on the S. That’s why the rest is blue."),
		m(0, "20", "Monday after school please! I’ll put the results on the front page before dinner. Everybody gets one vote here too.")}},
	{"tapes", "TV & radio", "Tape tree for the Disney special • round 3", []message{
		m(4, "17", "I can make four more copies of the concert special. Mine starts with the Disney logo and goes all the way through the credits. If you got a copy last time please help out the next person."),
		m(13, "18", "I can take two. My old tape has the first minute of my dad’s fishing show right in the middle of Justin’s close-up so I’m using your copy as the master."),
		m(19, "18", "Any chance somebody can do PAL? I sent a blank over last time and all I got back was snow :("),
		m(31, "19", "Kimmy I have a multi system VCR now. I can do yours after mine.")}},
	{"bus", "On tour", "My concert pictures are 23 pictures of the same hand", []message{
		m(3, "17", "Picked up my film today. Photo 1 is the tour bus. Photos 2 through 24 are the hand of the girl in front of me. She had a really nice French manicure."),
		m(15, "18", "Check the negatives against a lamp! Sometimes the lab crops the edge and you can get a different print."),
		m(3, "19", "UPDATE: one negative has the very top of Justin’s head. I’m getting an 8x10.")}},
	{"letter", "Just Justin", "Birthday scrapbook • please leave room for the binding", []message{
		m(26, "16", "We’re doing a page per state for Justin’s January birthday. I need your concert memories on ONE side only, and leave an inch on the left so I can punch holes."),
		m(14, "17", "Is glitter still okay? I have already done a regrettable amount of glitter."),
		m(26, "18", "Please put yours in a freezer bag. I’m still finding stars in the carpet from last year.")}},
	{"jersey", "Just Justin", "Does anyone have a clear shot of the basketball jersey?", []message{
		m(8, "15", "I’m trying to make a shirt like the one Justin wears at soundcheck. I can’t tell if the numbers have a silver edge or if that’s just the flash."),
		m(20, "17", "Silver. The shoes are white with a blue stripe too. My sister taped a blowup of her photo to the ceiling and I’ve had a lot of time to study this.")}},
	{"phone", "TV & radio", "Radio interview on the way to school this morning", []message{
		m(18, "16", "Did anyone catch what Justin said at the very end? The school bus pulled up and Mom turned the radio off mid sentence."),
		m(22, "16", "He was talking about bringing his own cereal on the road. I taped it but you can hear me telling my brother to be quiet about fourteen times.")}},
	{"canada", "On tour", "Toronto fans • meeting by the merchandise stand", []message{
		m(10, "15", "For the next show we should all wear the same blue ribbon so we can actually find each other. Last time I asked twelve girls if they were from the board."),
		m(7, "15", "I was number seven! You asked me twice!!")}},
	{"wall", "Photo swaps", "How do you hang a poster without pulling the paint off?", []message{
		m(25, "14", "Running out of room on the back of my door. The big Justin poster fell down last night and scared the life out of me. I thought somebody was in my room."),
		m(16, "15", "Put the tape on a piece of paper first. Also do NOT put it right above the heating vent. Mine waves at me.")}},
	{"photos", "Photo swaps", "Scans of Justin signing autographs after soundcheck", []message{
		m(21, "14", "I finally got the scanner working! There are three of Justin in the little blue shades. The last one is sideways. Turn your head, I don’t know how to fix it yet."),
		m(23, "15", "I turned my monitor. My dad would like a word.")}},
	{"first", "Just Justin", "New here? Tell us when you became a fan!", []message{
		m(0, "12", "Hi! I’m Lindsey. I started this page because my friends were tired of me bringing the same Justin pictures to lunch. Tell us about your first show or your favorite TV appearance!"),
		m(28, "13", "I was supposed to be buying my cousin a birthday present and came home with a Justin calendar. Her birthday was in March."),
		m(29, "14", "The Disney concert. I wore out the part where Justin talks to the audience. My VCR actually makes a different noise at that part now.")}},
}

func regularReply(id, room string) message {
	switch id {
	case "superteen":
		return m(25, "20", "Dad just walked in, stood there watching it turn for a minute and asked if we could do this with the Christmas cards.")
	case "j14":
		return m(14, "20", "OK there was ONE flap that said JC. I glued it shut.")
	case "trade":
		return m(24, "20", "Package is ready! I put DO NOT BEND on it and Dad asked me how I was going to get it into the mailbox.")
	case "starlake":
		return m(17, "20", "Mom says you can use the picture but under no circumstances am I to glue the number back on.")
	}

	switch room {
	case "On tour":
		return m(17, "20", "Did anyone else get the disposable camera prints back today? The lady at the drugstore knew which concert I went to before I even told her.")
	case "TV & radio":
		return m(4, "20", "My tape is still running. If somebody spots Justin, please post the time on the VCR counter. My little brother reset ours.")
	case "Magazines & posters":
		return m(21, "20", "Does anybody need a copy for their binder? Mom says I can do two more before the copier runs out of toner.")
	case "Photo swaps":
		return m(15, "20", "Please save the originals too! I saved over the big picture with the little one and now Justin is the size of a postage stamp.")
	default:
		return m(0, "20", "I’ve put another page in the birthday book. If you want to be in it please leave a note here before December. No more loose glitter, my mom said.")
	}
}
