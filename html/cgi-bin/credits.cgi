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


&Header::openbox('100%', 'left', _('Sponsorship'));

print <<END
<p>@{[ _('<strong>IPFire</strong> is developed and maintained as an independent open source project and is used to protect networks of all sizes. Its sponsors fund the work that keeps it secure and moves it forward: timely security updates, new features and support for new hardware. If your organisation relies on IPFire, please consider sponsoring the project.') ]}</p>

<p class="has-text-centered">
	<a href="https://www.ipfire.org/sponsors">
		<strong>@{[ _('Sponsor IPFire') ]}</strong>
	</a>
</p>
END
;
&Header::closebox();

&Header::openbox('100%', 'left',);

print <<END
<p class="has-text-centered">
	@{[ _('Visit Us At:') ]} <strong><a href='https://www.ipfire.org/' target="_blank">https://www.ipfire.org/</a></strong>
</p>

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
Pavel Borecki,
Daniel Weismüller,
Timo Eissler,
Ben Schweikert,
fang xn,
Peter Pfeiffer,
Daniel Glanzmann,
Heiner Schmeling,
Stephan Feddersen,
Jon Murphy,
Stéphane Pautrel,
Tim FitzGeorge,
Antonio Quartulli,
Stephen Cuka,
Ersan Yildirim,
Jan Lentfer,
Marcus Scholz,
Tom H,
Alexander Koch,
Jörn-Ingo Weigert,
Roberto Peña,
Peer Dietzmann,
Lars Schuhmacher,
Wolfgang Apolinarski,
Alfred Haas,
Bernhard Bitsch,
Umberto Parma,
Vincent Li,
pekseg pek,
Borut Hudina,
D s,
Fabio Fernandes,
Rene Zingel,
Sascha Kilian,
Ronald Wiesinger,
Sebastien Gislain,
Florian Bührle,
Marcel Follert,
Nicolas Gatinho,
Justin Luth,
Mathew McBride,
Michael Eitelwein,
Rico Hoppe,
Rob Brewer,
Dominik Hassler,
Ramax Lo,
paolo rossi,
Frank Dekker,
Gabriel Rolland,
Hans Horsten,
Julio Lira,
Abdulaziz A,
Adam Gibbons,
Anton D. Seliverstov,
Bernhard Bittner,
Binabik CC,
David Kleuker,
Jakub Ratajczak,
Jorrit de Jonge,
Przemek Zdroik,
Alexander Rudolf Gruber,
Andrew Bellows,
Axel Gembe,
Bernhard Held,
Christoph Anderegg,
Daniel Aleksandersen,
Douglas Duckworth,
Eberhard Beilharz,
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
Philippe Scarselli,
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


&Header::closepage();
