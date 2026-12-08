#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2011  IPFire Team  <info@ipfire.org>                          #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################

use strict;

# enable only the following on debugging purpose
#use warnings;
#use CGI::Carp 'fatalsToBrowser';

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

&Header::showhttpheaders();

&Header::openpage(_('Credits'), 1, '');

&Header::openbigbox('100%', 'center');

&Header::openbox('100%', 'left', _('Donation'));

print <<END
<p>@{[ _('<strong>IPFire</strong> is driven and maintained by volunteers in their free time. To keep this project running costs incurred, if you like to support us we would be pleased by a small donation.') ]}</p>

<div align="center">
	<a href="https://www.ipfire.org/donate">
		<strong>@{[ _('Donation') ]}</strong>
	</a>
</div>
END
;
&Header::closebox();

&Header::openbox('100%', 'left',);

print <<END
<br>
<center>
	@{[ _('Visit Us At:') ]} <b><a href='https://www.ipfire.org/' target="_blank">https://www.ipfire.org/</a></b>
</center>
<br><br>

<p>
	<!-- CONTRIBUTORS -->
Michael Tremer,
Arne Fitzenreiter,
Adolf Belka,
Peter Müller,
Stefan Schantl,
Matthias Fischer,
Christian Schmidt,
Alexander Marx,
Jonatan Schlag,
Erik Kapfer,
Jan Paul Tücking,
Dirk Wagner,
Marcel Lorenz,
Leo-Andres Hofmann,
Robin Roevens,
Alf Høgemark,
Daniel Weismüller,
Timo Eissler,
Ben Schweikert,
Peter Pfeiffer,
Daniel Glanzmann,
Heiner Schmeling,
Stephan Feddersen,
Jon Murphy,
Stéphane Pautrel,
Tim FitzGeorge,
Stephen Cuka,
Jan Lentfer,
Marcus Scholz,
Alexander Koch,
Antonio Quartulli,
Ersan Yildirim,
Jörn-Ingo Weigert,
Pavel Borecki,
Peer Dietzmann,
Roberto Peña,
Tom H,
Lars Schuhmacher,
Wolfgang Apolinarski,
fang xn,
Alfred Haas,
Bernhard Bitsch,
Rene Zingel,
Sascha Kilian,
Umberto Parma,
Ronald Wiesinger,
Vincent Li,
Florian Bührle,
Justin Luth,
Mathew McBride,
Michael Eitelwein,
Rico Hoppe,
Rob Brewer,
Borut Hudina,
Dominik Hassler,
Ramax Lo,
Frank Dekker,
Gabriel Rolland,
Hans Horsten,
Julio Lira,
Marcel Follert,
Abdulaziz A,
Adam Gibbons,
Anton D. Seliverstov,
Bernhard Bittner,
Binabik CC,
David Kleuker,
Jakub Ratajczak,
Jorrit de Jonge,
Przemek Zdroik,
Sebastien GISLAIN,
Alexander Rudolf Gruber,
Andrew Bellows,
Axel Gembe,
Bernhard Held,
Christoph Anderegg,
Daniel Aleksandersen,
Douglas Duckworth,
Eberhard Beilharz,
Ersan Yildirim Ersan,
Gerd Hoerst,
Giovanni Aneloni,
Heino Gutschmidt,
Jan Behrens,
Jochen Kauz,
Julian McConnell,
Kay-Michael Köhler,
Kim Wölfel,
Logan Schmidt,
Luca Trevisani,
Ludwig Ertl,
Markus Untersee,
Nico Prenzel,
Oliver Fuhrer,
Osmar Gonzalez,
Paul T. Simmons,
Philippe SCARSELLI,
Robert Möker,
Stefan Ernst,
Stefan Ferstl,
Steffen Klammer,
Thomas Cekal,
Thomas Ebert,
Timmothy Wilson,
ip acc1253
	<!-- END -->
</p>
END
;
&Header::closebox();

&Header::closebigbox();

&Header::closepage();
