#!/usr/bin/env python3
"""Copies the posts of an archived Mastodon account into an account here.

  scripts/import_mastodon.py <archive.json> --instance <id> --user-id <n> \\
      [--ssh <host>] [--container <name>] [--dry-run]

The archive is the JSON file that mastodon-archive or mastodon-backup keeps,
with its pictures in the folder of the same name. With --ssh the server runs
in Docker on that machine; without it, in Docker on this one.

Run it as often as you like: only posts that are new or have changed since the
last run are sent, and the server skips any it already has. What was sent is
noted beside the archive, in <archive>.sent-<instance>-<user id>.json. That
note can be deleted, which only makes the next run send everything again.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.parse

KEPT = (
	"id" , "created_at" , "edited_at" , "content" , "spoiler_text" , "sensitive" ,
	"visibility" , "language" , "in_reply_to_id" ,
)


def line_of( status , media_folder ):
	"""The post as the server reads it, or why it cannot be sent."""
	if status.get( "reblog" ):
		return None , "it is a boost"
	if status.get( "poll" ):
		return None , "it is a poll"
	post = { name: status[ name ] for name in KEPT if status.get( name ) is not None }
	post[ "id" ] = str( post[ "id" ] )
	if "in_reply_to_id" in post:
		post[ "in_reply_to_id" ] = str( post[ "in_reply_to_id" ] )
	app = status.get( "application" )
	if app:
		post[ "application" ] = { "name": app.get( "name" ) , "website": app.get( "website" ) }
	files = []
	for media in status.get( "media_attachments" ) or []:
		path = urllib.parse.unquote( urllib.parse.urlparse( media.get( "url" ) or "" ).path )
		path = os.path.realpath( os.path.join( media_folder , path.lstrip( "/" ) ) )
		if not path.startswith( os.path.realpath( media_folder ) + os.sep ) or not os.path.isfile( path ):
			return None , "a picture of it is not in the archive"
		files.append( { "description": media.get( "description" ) , "path": path } )
	post[ "media_attachments" ] = files
	return post , ""


def with_files( post ):
	"""The post with its pictures read in, which is done one post at a time."""
	files = []
	for file in post[ "media_attachments" ]:
		with open( file[ "path" ] , "rb" ) as source:
			data = base64.b64encode( source.read() ).decode()
		files.append( { "description": file[ "description" ] , "data": data } )
	return { **post , "media_attachments": files }


def digest_of( post ):
	return hashlib.sha256( json.dumps( post , sort_keys = True ).encode() ).hexdigest()[ :16 ]


def read_note( path ):
	try:
		with open( path ) as source:
			return json.load( source )
	except FileNotFoundError:
		return {}


def write_note( path , note ):
	with tempfile.NamedTemporaryFile( "w" , dir = os.path.dirname( path ) , delete = False ) as out:
		json.dump( note , out )
	os.replace( out.name , path )


def main():
	parser = argparse.ArgumentParser( description = __doc__.split( "\n" )[ 0 ] )
	parser.add_argument( "archive" )
	parser.add_argument( "--instance" , required = True )
	parser.add_argument( "--user-id" , required = True , type = int )
	parser.add_argument( "--ssh" , default = "" )
	parser.add_argument( "--container" , default = "mastodon" )
	parser.add_argument( "--dry-run" , action = "store_true" , help = "say what would be sent" )
	args = parser.parse_args()

	archive = os.path.abspath( args.archive )
	folder = os.path.splitext( archive )[ 0 ]
	note_path = f"{folder}.sent-{args.instance}-{args.user_id}.json"
	with open( archive ) as source:
		statuses = json.load( source )[ "statuses" ]
	note = read_note( note_path )

	posts = {}
	left_out = {}
	for status in statuses:
		post , reason = line_of( status , folder )
		if post is None:
			left_out[ str( status[ "id" ] ) ] = reason
		else:
			posts[ post[ "id" ] ] = post
	digests = { id: digest_of( post ) for id , post in posts.items() }
	# The oldest first, so an answer comes after what it answers.
	fresh = sorted( ( id for id in posts if note.get( id ) != digests[ id ] ) , key = lambda id: posts[ id ][ "created_at" ] )
	for id , reason in left_out.items():
		print( f"left out {id}: {reason}" )
	print( f"{len( posts )} posts in the archive, {len( fresh )} to send" , flush = True )
	if args.dry_run or not fresh:
		return 0

	command = [
		"docker" , "exec" , "-i" , args.container , "/app/server" , "manage" ,
		"--instance" , args.instance , "import-posts" , "--user-id" , str( args.user_id ) ,
	]
	if args.ssh:
		command = [ "ssh" , "-o" , "BatchMode=yes" , "-C" , args.ssh , shlex.join( command ) ]
	with tempfile.TemporaryFile( "w+" ) as answer:
		server = subprocess.Popen( command , stdin = subprocess.PIPE , stdout = answer , text = True )
		try:
			with server.stdin as sink:
				for id in fresh:
					sink.write( json.dumps( with_files( posts[ id ] ) ) + "\n" )
		except BrokenPipeError:
			pass  # It stopped early, and says why itself.
		failed = server.wait()
		answer.seek( 0 )
		said = answer.read()
	print( said , end = "" )
	if failed:
		print( "The import did not finish. Run it again: what arrived is not sent twice." , file = sys.stderr )
		return 1
	skipped = set( re.findall( r"^skipped (\S+):" , said , re.M ) )
	note.update( { id: digests[ id ] for id in fresh if id not in skipped } )
	write_note( note_path , note )
	return 0


if __name__ == "__main__":
	sys.exit( main() )
